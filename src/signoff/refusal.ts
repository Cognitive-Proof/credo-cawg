/** This side refuses to go on: `code` is the problem it reports, the message says why. */
export class SignoffRefusal extends Error {
  public constructor(
    public readonly code: string,
    message: string
  ) {
    super(message)
  }
}
