'use client';
import posthog from 'posthog-js';

posthog.init('phc_PayDeskProjectKey123', { api_host: 'https://eu.posthog.com', session_recording: { maskAllInputs: false } });

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
