import type { Metadata } from "next";
import { Geist } from "next/font/google";
import "./globals.css";

// Use one consistent typeface throughout the application.
const geist = Geist({ subsets: ["latin"], display: "swap" });

export const metadata: Metadata = {
  title: "LinkShield | Check before you trust",
  description: "Inspect links and authorized source files for common security risks with LinkShield.",
};

// The root layout provides shared metadata and typography.
export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body className={geist.className}>{children}</body></html>;
}