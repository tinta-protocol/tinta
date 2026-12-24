/**
 * UI-level minimum keystore passphrase length for creation forms.
 *
 * The low-level pqKeystore.ts API stays unchanged (existing keystores with
 * shorter passphrases remain importable/unlockable); only new UI creation
 * flows enforce the 8-character minimum.
 */

export const MIN_KEYSTORE_PASSWORD_LENGTH = 8;
export const PASSWORD_TOO_SHORT_ERROR =
  'Password must be at least 8 characters';

export function isValidNewKeystorePassword(password: string): boolean {
  return typeof password === 'string' && password.length >= MIN_KEYSTORE_PASSWORD_LENGTH;
}

export function newKeystorePasswordError(password: string): string | null {
  if (typeof password !== 'string' || password.length === 0) {
    return 'Enter a password (never persisted to storage).';
  }
  if (!isValidNewKeystorePassword(password)) {
    return PASSWORD_TOO_SHORT_ERROR;
  }
  return null;
}
