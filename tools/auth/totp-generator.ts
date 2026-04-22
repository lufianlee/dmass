import { createHmac } from 'crypto';

/**
 * RFC 6238 TOTP 생성기.
 */
export class TOTPGenerator {
  static generate(secret: string, time_step = 30, digits = 6): string {
    const counter = Math.floor(Date.now() / 1000 / time_step);
    return TOTPGenerator.generate_for_counter(secret, counter, digits);
  }

  static seconds_remaining(time_step = 30): number {
    return time_step - (Math.floor(Date.now() / 1000) % time_step);
  }

  static generate_safe(secret: string, buffer_seconds = 5): string {
    const remaining = TOTPGenerator.seconds_remaining();
    if (remaining <= buffer_seconds) {
      const next_counter = Math.floor(Date.now() / 1000 / 30) + 1;
      return TOTPGenerator.generate_for_counter(secret, next_counter);
    }
    return TOTPGenerator.generate(secret);
  }

  private static generate_for_counter(secret: string, counter: number, digits = 6): string {
    const bytes = TOTPGenerator.base32_decode(secret);
    const counter_buf = Buffer.alloc(8);
    counter_buf.writeBigInt64BE(BigInt(counter));
    const hmac = createHmac('sha1', bytes);
    hmac.update(counter_buf);
    const hash = hmac.digest();
    const offset = hash[hash.length - 1] & 0x0f;
    const code =
      (((hash[offset] & 0x7f) << 24) |
        ((hash[offset + 1] & 0xff) << 16) |
        ((hash[offset + 2] & 0xff) << 8) |
        (hash[offset + 3] & 0xff)) %
      Math.pow(10, digits);
    return code.toString().padStart(digits, '0');
  }

  private static base32_decode(secret: string): Buffer {
    const base32_chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const cleaned = secret.toUpperCase().replace(/\s/g, '').replace(/=/g, '');
    let bits = '';
    for (const char of cleaned) {
      const val = base32_chars.indexOf(char);
      if (val === -1) continue;
      bits += val.toString(2).padStart(5, '0');
    }
    const bytes = Buffer.alloc(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    }
    return bytes;
  }
}
