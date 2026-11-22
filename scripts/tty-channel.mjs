// IByteChannel over a Linux tty, for scripts that drive a real NeuraiHW device
// from Node. Uses stty to put the port in raw mode.
import { execFileSync } from "node:child_process";
import { open } from "node:fs/promises";

export class TtyChannel {
  constructor(path) {
    this.path = path;
    this.handle = null;
    this.listener = () => {};
    this.reading = false;
  }
  get isOpen() {
    return this.handle !== null;
  }
  onData(handler) {
    this.listener = handler;
  }
  async open() {
    execFileSync("stty", ["-F", this.path, "115200", "raw", "-echo", "-hupcl"]);
    this.handle = await open(this.path, "r+");
    this.reading = true;
    (async () => {
      const buffer = Buffer.alloc(4096);
      while (this.reading && this.handle) {
        try {
          const { bytesRead } = await this.handle.read(buffer, 0, buffer.length, null);
          if (bytesRead > 0) this.listener(Uint8Array.from(buffer.subarray(0, bytesRead)));
        } catch {
          break;
        }
      }
    })();
  }
  async write(data) {
    await this.handle.write(data);
  }
  async close() {
    // A pending tty read can keep close() waiting until the device sends
    // another byte, so the handle is released without waiting for it.
    this.reading = false;
    const handle = this.handle;
    this.handle = null;
    handle?.close().catch(() => {});
  }
}
