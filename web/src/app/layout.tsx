import type { Metadata, Viewport } from "next";
import { cookies, headers } from "next/headers";
import type { ReactNode } from "react";
import { THEME_COOKIE, themeOf } from "@/components/shell/cookies";
import { Early } from "@/components/shell/early";
import { FirstPaint } from "@/components/shell/first-paint";
import { StyleNonce } from "@/components/shell/style-nonce";
import { FONTS } from "./fonts";
import "./globals.css";

export const metadata: Metadata = {
  title: { default: "Sentinel", template: "%s | Sentinel" },
  description: "Continuous integration on your own machines",
  robots: { index: false },
};

/** `--background`, for the bars a browser draws around the page. */
export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#fdfdfe" },
    { media: "(prefers-color-scheme: dark)", color: "#101113" },
  ],
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  const [jar, sent] = await Promise.all([cookies(), headers()]);
  const theme = themeOf(jar.get(THEME_COOKIE)?.value);
  return (
    <html lang="en" className={`${FONTS} ${theme === "system" ? "" : theme}`} suppressHydrationWarning>
      <head>
        <Early nonce={sent.get("x-nonce") ?? undefined} />
        <FirstPaint nonce={sent.get("x-nonce") ?? undefined} />
        <StyleNonce nonce={sent.get("x-nonce") ?? undefined} />
      </head>
      <body>{children}</body>
    </html>
  );
}
