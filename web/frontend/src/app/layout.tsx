import type { Metadata } from 'next';
import { Suspense } from 'react';
import './globals.css';
import { Shell } from '@/components/Shell';

export const metadata: Metadata = {
  title: 'HTCondor audit',
  description: "Read-only views of an HTCondor pool's audit trail, collected by htcondor-auditd",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen">
        <Shell>
          <Suspense fallback={<p className="p-6 text-sm text-ink-500">Loading…</p>}>{children}</Suspense>
        </Shell>
      </body>
    </html>
  );
}
