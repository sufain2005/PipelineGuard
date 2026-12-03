import type { Metadata } from 'next';
import './globals.css';

export const metadata: Metadata = {
  title: 'PipelineGuard — DevSecOps Platform',
  description:
    'Security scanning, policy enforcement, finding remediation, and release evidence for JS/TS and Flutter/Dart.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-dvh antialiased">{children}</body>
    </html>
  );
}
