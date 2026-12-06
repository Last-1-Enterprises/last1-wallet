export class WalletError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "WalletError";
    this.code = code;
  }
}

export function isWalletError(error: unknown): error is WalletError {
  return error instanceof WalletError;
}
