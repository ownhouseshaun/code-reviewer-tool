// Planted: a whole personal record sent to the AI provider.
export async function ask(client: any, employee: any, question: string) {
  return client.messages.create({
    model: 'claude-sonnet-5-5',
    max_tokens: 512,
    system: `Employee record: ${JSON.stringify(employee)}`,
    messages: [{ role: 'user', content: question }],
  });
}
