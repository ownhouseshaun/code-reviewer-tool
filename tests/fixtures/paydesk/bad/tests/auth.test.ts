import { describe, expect, it } from 'vitest';
import { hashPassword } from '../lib/auth';

describe('hashPassword', () => {
  it('is stable', () => expect(hashPassword('a')).toBe(hashPassword('a')));
});
