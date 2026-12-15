import type { Metadata } from "next";
import { Geist } from "next/font/google";
import "./globals.css";

// Keep one typeface throughout the LinkShield interface.
const geist = Geist({ subsets: ["latin"], display: "swap" });

export const metadata: Metadata = {
  title: "LinkShield",
  description: "LinkShield security checks.",
};

// The root layout supplies shared typography and page metadata.
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body className={geist.className}>{children}</body>
    </html>
  );
}
