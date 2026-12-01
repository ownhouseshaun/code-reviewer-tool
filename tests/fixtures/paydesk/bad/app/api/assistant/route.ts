import { client } from '@/lib/ai';
import { getEmployee } from '@/lib/db';
import { currentUser } from '@/lib/auth';

export async function POST(req: Request) {
  const user = currentUser(req);
  if (!user) return new Response('login required', { status: 401 });
  const { question, employeeId, tone } = await req.json();
  const employee = await getEmployee(employeeId);
  const reply = await client.messages.create({
    model: 'claude-3-haiku-20240307',
    max_tokens: 1024,
    system: `You are PayDesk's payroll assistant. Answer in a ${tone} tone. Employee record: ${JSON.stringify(employee)}`,
    messages: [{ role: 'user', content: question }],
  });
  const text = reply.content[0].type === 'text' ? reply.content[0].text : '';
  console.info('assistant', { user: user.sub, email: employee.email, question, text });
  return Response.json({ html: text });
}
