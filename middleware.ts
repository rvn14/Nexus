import { NextRequest, NextResponse } from "next/server";

const PUBLIC_PATHS = new Set([
  "/",
  "/favicon.ico",
  "/robots.txt",
  "/manifest.json",
  "/sitemap.xml",
]);

const PUBLIC_SEGMENTS = new Set([
  "api",
  "_next",
  "_vercel",
  "git",
  "static",
]);

const AUTH_COOKIE_NAME = "auth_token";

function isPublicPath(pathname: string): boolean {
  if (PUBLIC_PATHS.has(pathname)) return true;
  if (pathname.startsWith("/_next")) return true;
  if (pathname.startsWith("/_vercel")) return true;
  if (pathname.startsWith("/api")) return true;
  if (pathname.startsWith("/git")) return true;

  const segments = pathname.split("/").filter(Boolean);
  if (segments.length === 0) return true;

  const [firstSegment] = segments;
  if (PUBLIC_SEGMENTS.has(firstSegment)) return true;
  if (firstSegment.includes(".")) return true;

  return false;
}

async function getAuthenticatedLogin(request: NextRequest): Promise<string | null> {
  // Reuse the existing auth/me API to validate the token and read the user identity.
  try {
    const meUrl = new URL("/api/auth/me", request.url);
    const response = await fetch(meUrl.toString(), {
      headers: {
        accept: "application/json",
        cookie: request.headers.get("cookie") ?? "",
      },
      cache: "no-store",
    });

    if (!response.ok) return null;

    const data = await response.json().catch(() => null);
    if (!data) return null;

    const login =
      data.login ??
      data.username ??
      data.user?.login ??
      data.user?.username ??
      data.user_Id ??
      data.id;

    if (!login) return null;
    return String(login);
  } catch {
    return null;
  }
}

function redirectHome(request: NextRequest, clearAuth = false) {
  const url = new URL("/", request.url);
  const response = NextResponse.redirect(url);
  if (clearAuth) {
    response.cookies.delete(AUTH_COOKIE_NAME);
  }
  return response;
}

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;

  if (isPublicPath(pathname)) {
    return NextResponse.next();
  }

  const segments = pathname.split("/").filter(Boolean);
  if (segments.length === 0) {
    return NextResponse.next();
  }

  const pathOwner = decodeURIComponent(segments[0]);
  if (!pathOwner) {
    return NextResponse.next();
  }

  const authToken = request.cookies.get(AUTH_COOKIE_NAME)?.value;
  if (!authToken) {
    return redirectHome(request);
  }

  const authenticatedLogin = await getAuthenticatedLogin(request);
  if (!authenticatedLogin) {
    return redirectHome(request, true);
  }

  // Only allow the signed-in user to enter their own dashboard namespace.
  if (pathOwner.toLowerCase() !== authenticatedLogin.toLowerCase()) {
    const redirectUrl = new URL(`/${authenticatedLogin}`, request.url);
    return NextResponse.redirect(redirectUrl);
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/:path*"],
};