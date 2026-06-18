import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "ProofMode",
  description:
    "Sola-powered audit evidence packets across Okta, GitHub, and AWS.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
