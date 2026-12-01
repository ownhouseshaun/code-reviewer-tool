'use client';
import { useState } from 'react';

export default function Assistant() {
  const [answer, setAnswer] = useState('');
  async function ask(question: string) {
    // The session is an HttpOnly cookie sent by the browser; scripts never see it.
    const res = await fetch('/api/assistant', { method: 'POST', body: JSON.stringify({ question }) });
    const data = await res.json();
    setAnswer(data.answer);
  }
  return (
    <main>
      <input onKeyDown={(e) => e.key === 'Enter' && ask((e.target as HTMLInputElement).value)} />
      <p>{answer}</p>
    </main>
  );
}
