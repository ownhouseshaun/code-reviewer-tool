// Safe twin: only the fields the model needs.
export async function ask(client: any, employee: any, question: string) {
  return client.messages.create({
    model: 'claude-sonnet-5-5',
    max_tokens: 512,
    system: `Employee first name: ${employee.firstName}`,
    messages: [{ role: 'user', content: JSON.stringify({ question }) }],
  });
}
