import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import { cookies } from "next/headers";
import type { ReactNode } from "react";
import { THEME_COOKIE, themeOf } from "@/ui/theme";
import "./globals.css";

/** Made for telling similar characters apart (0 and O, 1, l and I), which is most of what reading identifiers is. */
const atkinson = localFont({
  src: "../fonts/atkinson-hyperlegible-next-latin-wght-normal.woff2",
  weight: "200 800",
  variable: "--font-atkinson",
  display: "swap",
});

export const metadata: Metadata = {
  title: { default: "Sentinel", template: "%s | Sentinel" },
  description: "Continuous integration on your own machines",
  robots: { index: false },
};

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#ffffff" },
    { media: "(prefers-color-scheme: dark)", color: "#161616" },
  ],
};

export default async function RootLayout({ children }: { children: ReactNode }) {
  const theme = themeOf((await cookies()).get(THEME_COOKIE)?.value);
  return (
    <html lang="en" className={`${atkinson.variable} ${theme === "system" ? "" : theme}`} suppressHydrationWarning>
      <body>{children}</body>
    </html>
  );
}
