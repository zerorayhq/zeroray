// @zeroray/remote-client: the HTML5 remote session client of WS6
// (specification section 5.6, IF-7 api/spec/remote-channel.md).
export { RemoteClient, type Credentials, type RemoteClientOptions } from "./client.ts";
export {
  ZeroRayTunnel,
  type ConnectionStatus,
  type DisplaySize,
  type RecordingMode,
  type RecordingState,
  type SocketFactory,
  type SocketLike,
  type TunnelOptions,
} from "./tunnel.ts";
export { buildLayout, keysymFor, type OnScreenKeyboardLayoutId, type OskKey, type OskLayout } from "./osk.ts";
export { CloseCode, SUBPROTOCOL, encode, endReason, parseMessage, reconnectable, type EndReason, type Instruction } from "./protocol.ts";
