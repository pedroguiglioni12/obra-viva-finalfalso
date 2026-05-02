import { auth } from "@/lib/auth";
import { NextResponse } from "next/server";
import { getRequestId } from "@/lib/security/request-context";
import { hasSellerAccess } from "@/lib/security/seller-access";

const SECURITY_HEADERS: Record<string, string> = {
  "X-Frame-Options": "DENY",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy":
    "camera=(), microphone=(), geolocation=(), browsing-topics=()",
  "Cross-Origin-Opener-Policy": "same-origin",
};

function withSecurityHeaders(response: NextResponse, requestId: string) {
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    response.headers.set(key, value);
  }
  response.headers.set("X-Request-Id", requestId);
  return response;
}

export default auth((req) => {
  const { pathname } = req.nextUrl;
  const roles = (req.auth?.user?.roles as string[]) || [];
  const requestId = getRequestId(req);
  const isSellerApi = pathname.startsWith("/api/vendedor/");
  const isAdminApi = pathname.startsWith("/api/admin/");
  if (isSellerApi) {
    if (!req.auth?.user?.id) {
      return withSecurityHeaders(
        NextResponse.json({ error: "No autorizado." }, { status: 401 }),
        requestId
      );
    }
    if (!hasSellerAccess(roles)) {
      return withSecurityHeaders(
        NextResponse.json(
          { error: "No tenés permisos para acceder al área de vendedor." },
          { status: 403 }
        ),
        requestId
      );
    }
  }

  if (isAdminApi) {
    if (!req.auth?.user?.id) {
      return withSecurityHeaders(
        NextResponse.json({ error: "No autorizado." }, { status: 401 }),
        requestId
      );
    }
    if (!roles.includes("admin")) {
      return withSecurityHeaders(
        NextResponse.json(
          { error: "No tenés permisos para acceder al área admin." },
          { status: 403 }
        ),
        requestId
      );
    }
  }

  if (pathname.startsWith("/dashboard/admin")) {
    if (!roles.includes("admin")) {
      return withSecurityHeaders(
        NextResponse.redirect(new URL("/", req.url)),
        requestId
      );
    }
  }

  const canAccessOperadorRoutes =
    roles.some((r) => String(r).toLowerCase() === "auction_operator") ||
    roles.some((r) => String(r).toLowerCase() === "admin");

  if (pathname.startsWith("/dashboard/operador")) {
    if (!canAccessOperadorRoutes) {
      return withSecurityHeaders(
        NextResponse.redirect(new URL("/", req.url)),
        requestId
      );
    }
  }

  if (pathname.startsWith("/api/subastta/operator/")) {
    if (!req.auth?.user?.id) {
      return withSecurityHeaders(
        NextResponse.json({ error: "No autorizado." }, { status: 401 }),
        requestId
      );
    }
    if (!canAccessOperadorRoutes) {
      return withSecurityHeaders(
        NextResponse.json(
          { error: "No tenés permisos de operador de subastas." },
          { status: 403 }
        ),
        requestId
      );
    }
  }

  if (pathname.startsWith("/dashboard/editor")) {
    if (!roles.includes("editor") && !roles.includes("admin")) {
      return withSecurityHeaders(
        NextResponse.redirect(new URL("/", req.url)),
        requestId
      );
    }
  }

  const response = NextResponse.next({
    request: {
      headers: new Headers(req.headers),
    },
  });

  return withSecurityHeaders(response, requestId);
});

export const config = {
  matcher: [
    "/dashboard/:path*",
    "/api/vendedor/:path*",
    "/api/admin/:path*",
    "/api/subastta/operator/:path*",
  ],
};