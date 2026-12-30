/**
 * Optional hegota-devnet-1 frame encoder. Builds the field layout only.
 * This prototype does not send the encoded bytes to any public network.
 */
export type EncodedFrame = {
  mode: number;
  target: string;
  gasLimit: bigint;
  value: bigint;
  data: string;
};

export function encodeHegotaFrameTx(sender: string, frames: EncodedFrame[]): {
  label: string;
  modeled: true;
  sender: string;
  frames: EncodedFrame[];
} {
  if (frames.length === 0) throw new Error("no frames");
  if (frames[0]!.mode !== 1) throw new Error("first frame must be VERIFY");
  return {
    label: "hegota-devnet-1 frame layout, modeled locally, not broadcast",
    modeled: true,
    sender,
    frames,
  };
}
