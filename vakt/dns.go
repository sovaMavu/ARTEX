package vakt

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
)

// dnsFacts is what the domain's DNS had at the first look. The addresses are
// left out: CDNs change them all the time.
type dnsFacts struct {
	NS  []string `json:"ns"`
	MX  bool     `json:"mx"`
	SPF bool     `json:"spf"`
	// NextNS are the name servers seen instead of NS since NextSince.
	NextNS    []string  `json:"nextNs,omitempty"`
	NextSince time.Time `json:"nextSince,omitzero"`
}

// adoptNSAfter is how long new name servers are reported before they are the
// site's own.
const adoptNSAfter = 14 * 24 * time.Hour

// runDNS: the host's name servers and mail records against the first look.
func (s *Service) runDNS(ctx context.Context, j *job) result {
	st, url := j.site, j.site.StartURL
	if net.ParseIP(st.Host) != nil {
		return result{Status: "skipped", Code: "dns_unknown", URL: url}
	}
	var r struct {
		A     []string  `json:"A"`
		CNAME []string  `json:"CNAME"`
		MX    []string  `json:"MX"`
		NS    []string  `json:"NS"`
		TXT   []string  `json:"TXT"`
		Error *netError `json:"error"`
	}
	if err := s.call(ctx, j, "dns_lookup", map[string]any{"name": st.Host}, &r); err != nil {
		return errResult(err, url)
	}
	if r.Error != nil {
		return netResult(r.Error, url)
	}
	cur := dnsFacts{NS: set(lower(r.NS))}
	for _, mx := range r.MX {
		// "0 ." says the domain takes no mail; the runner drops the dot.
		cur.MX = cur.MX || len(strings.Fields(mx)) == 2
	}
	for _, txt := range r.TXT {
		cur.SPF = cur.SPF || strings.HasPrefix(strings.ToLower(txt), "v=spf1")
	}
	base := cur
	res := result{Status: "ok", Code: "dns_ok"}
	if st.DNS != nil {
		base = *st.DNS
		// A name server of a parent domain answers for a subdomain with none of its own.
		if len(base.NS) == 0 {
			base.NS = cur.NS
		}
		switch {
		case len(cur.NS) == 0:
		case slices.Equal(cur.NS, base.NS):
			base.NextNS, base.NextSince = nil, time.Time{}
		case !slices.Equal(cur.NS, base.NextNS):
			base.NextNS, base.NextSince = cur.NS, s.now().UTC()
		case s.now().Sub(base.NextSince) >= adoptNSAfter:
			base.NS, base.NextNS, base.NextSince = cur.NS, nil, time.Time{}
		}
		if len(base.NextNS) > 0 {
			res = result{Status: "warn", Code: "nameservers_changed", Params: map[string]any{"before": base.NS, "after": base.NextNS}}
		}
		// Missing mail records come first: mail to the owner stops now.
		missing := []string{}
		if base.MX && !cur.MX {
			missing = append(missing, "mx")
		}
		if base.SPF && !cur.SPF {
			missing = append(missing, "spf")
		}
		if len(missing) > 0 {
			res = result{Status: "warn", Code: "mail_dns_missing", Params: map[string]any{"missing": missing}}
			if missing[0] == "mx" {
				res.Status = "fail"
			}
		}
		base.MX, base.SPF = base.MX || cur.MX, base.SPF || cur.SPF
	}
	raw, err := json.Marshal(base)
	if err != nil {
		return errResult(err, url)
	}
	if _, err := s.db.Exec(`UPDATE vakt_sites SET dns=$2 WHERE site_id=$1`, st.ID, raw); err != nil {
		return errResult(err, url)
	}
	cname := ""
	if len(r.CNAME) > 0 {
		cname = strings.ToLower(r.CNAME[0])
	}
	res.URL, res.Measured = url, map[string]any{"a": set(r.A), "cname": cname}
	return res
}

// provider is the hosting a site shares with other sites that are down.
type provider struct {
	Key   string
	Sites int
}

// providerOf names a site's hosting from its DNS: the owner of the name it points
// to, else the network of its address; "" when neither says anything.
func providerOf(host, cname string, a []string) string {
	if cname != "" {
		if suffix, icann := publicsuffix.PublicSuffix(cname); !icann && strings.Contains(suffix, ".") {
			return suffix // customers of a host with names of their own, such as netlify.app
		}
		owner, err := publicsuffix.EffectiveTLDPlusOne(cname)
		own, _ := publicsuffix.EffectiveTLDPlusOne(host)
		if err == nil && owner != own {
			return owner
		}
	}
	for _, raw := range a {
		if ip, err := netip.ParseAddr(raw); err == nil && ip.Is4() {
			network, _ := ip.Prefix(16)
			return network.String()
		}
	}
	return ""
}

// sharedProviders finds the sites that are down at `before` and share their
// hosting with another one that is.
func (s *Service) sharedProviders(before time.Time) (map[string]provider, error) {
	rows, err := s.db.Query(`SELECT s.site_id::text, s.host, d.measured FROM vakt_sites s
CROSS JOIN LATERAL (SELECT code, at FROM vakt_results WHERE site_id=s.site_id AND check_name='up' AND status <> 'error' AND at < $2
  ORDER BY at DESC, id DESC LIMIT 1) u
CROSS JOIN LATERAL (SELECT measured FROM vakt_results WHERE site_id=s.site_id AND check_name='dns' AND status NOT IN ('error','skipped')
  ORDER BY at DESC, id DESC LIMIT 1) d
WHERE s.state='on' AND u.code='site_down' AND u.at >= $1`, before.Add(-outageLasts), before)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	keys, sites := map[string]string{}, map[string]int{}
	for rows.Next() {
		var id, host string
		var raw []byte
		var m struct {
			A     []string `json:"a"`
			CNAME string   `json:"cname"`
		}
		if err := rows.Scan(&id, &host, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		if key := providerOf(host, m.CNAME, m.A); key != "" {
			keys[id] = key
			sites[key]++
		}
	}
	out := map[string]provider{}
	for id, key := range keys {
		if sites[key] > 1 {
			out[id] = provider{Key: key, Sites: sites[key]}
		}
	}
	return out, rows.Err()
}
