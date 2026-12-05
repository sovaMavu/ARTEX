"use client";

import { useEffect, useState } from "react";

import { auth } from "@/lib/auth";
import { OPERATOR, type Operator } from "@/lib/operator";

/**
 * With password login on (ARTEX_REQUIRE_AUTH=1) the user comes from the session
 * token; with login off there is no token and one fixed local operator
 * (server/auth_mode.go).
 */
export function useCurrentUser(): Operator {
  const [user, setUser] = useState<Operator>(OPERATOR);

  useEffect(() => {
    const u = auth.getCurrentUser();
    if (u) setUser(u);
  }, []);

  return user;
}
