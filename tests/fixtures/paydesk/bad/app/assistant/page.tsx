'use client';
import { useState } from 'react';

export default function Assistant() {
  const [answer, setAnswer] = useState('');
  async function ask(question: string) {
    const res = await fetch('/api/assistant', {
      method: 'POST',
      headers: { Authorization: `Bearer ${localStorage.getItem('token')}` },
      body: JSON.stringify({ question, employeeId: localStorage.getItem('employeeId'), tone: 'friendly' }),
    });
    const data = await res.json();
    setAnswer(data.html);
  }
  return (
    <main>
      <input onKeyDown={(e) => e.key === 'Enter' && ask((e.target as HTMLInputElement).value)} />
      <div dangerouslySetInnerHTML={{ __html: answer }} />
    </main>
  );
}
