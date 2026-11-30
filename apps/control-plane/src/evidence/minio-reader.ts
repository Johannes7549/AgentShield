import { Client } from "minio";
import type { ObjectReader } from "./evidence.service";

export interface MinioSettings {
  endpoint: string;
  port?: number;
  useSSL: boolean;
  accessKey: string;
  secretKey: string;
}

export class MinioReader implements ObjectReader {
  private readonly client: Client;

  constructor(settings: MinioSettings) {
    this.client = new Client({
      endPoint: settings.endpoint,
      port: settings.port,
      useSSL: settings.useSSL,
      accessKey: settings.accessKey,
      secretKey: settings.secretKey,
    });
  }

  async read(bucket: string, key: string): Promise<Buffer> {
    const stream = await this.client.getObject(bucket, key);
    const chunks: Buffer[] = [];
    let total = 0;
    for await (const chunk of stream) {
      const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as Uint8Array);
      total += buffer.length;
      if (total > 8 << 20) {
        stream.destroy();
        throw new Error("evidence object is too large");
      }
      chunks.push(buffer);
    }
    return Buffer.concat(chunks);
  }
}
