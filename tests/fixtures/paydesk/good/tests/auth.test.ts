import { describe, expect, it } from 'vitest';
import bcrypt from 'bcryptjs';
import { verifyPassword } from '../lib/auth';

describe('verifyPassword', () => {
  it('accepts the right password and rejects a wrong one', async () => {
    const hash = await bcrypt.hash('correct horse', 10);
    expect(await verifyPassword('correct horse', hash)).toBe(true);
    expect(await verifyPassword('wrong', hash)).toBe(false);
  });
});
