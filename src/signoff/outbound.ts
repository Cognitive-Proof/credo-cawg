import { DidCommMessage, type DidCommV2PlaintextMessage, ReturnRouteTypes } from '@credo-ts/didcomm'

/** A message given as its complete v2 plaintext: Credo sends it as it is. */
export class SignoffOutboundMessage extends DidCommMessage {
  public constructor(private readonly plaintext: DidCommV2PlaintextMessage) {
    super()
    Object.assign(this, { supportedDidCommVersions: ['v2'] })
    this.id = plaintext.id
    ;(this as { type: string }).type = plaintext.type
    // Credo keeps the WebSocket open only for a message that asks for return routing
    if (plaintext.return_route === 'all') this.setReturnRouting(ReturnRouteTypes.all)
  }

  public toV2Plaintext(): DidCommV2PlaintextMessage {
    return JSON.parse(JSON.stringify(this.plaintext)) as DidCommV2PlaintextMessage
  }
}
