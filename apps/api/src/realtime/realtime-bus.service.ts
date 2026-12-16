import { randomUUID } from "node:crypto";

import { Injectable, Logger, type OnModuleDestroy } from "@nestjs/common";
import type { Redis } from "ioredis";

import { RedisService } from "../redis/redis.service.js";
import type { RealtimeEvent } from "./realtime.events.js";

export const REALTIME_PUBSUB_CHANNEL = "cyberledger:realtime:events";

export type RealtimeEventHandler = (event: RealtimeEvent) => void | Promise<void>;

interface PubSubEnvelope {
  readonly originId: string;
  readonly event: RealtimeEvent;
}

@Injectable()
export class RealtimeBusService implements OnModuleDestroy {
  private readonly logger = new Logger(RealtimeBusService.name);
  private readonly instanceId = randomUUID();
  private readonly handlers = new Set<RealtimeEventHandler>();
  private subscriber: Redis | null = null;

  constructor(private readonly redis: RedisService) {}

  async publish(event: RealtimeEvent): Promise<void> {
    this.dispatchLocally(event);

    const client = this.redis.getClient();
    if (!client) {
      return;
    }

    const envelope: PubSubEnvelope = {
      originId: this.instanceId,
      event,
    };

    try {
      await client.publish(REALTIME_PUBSUB_CHANNEL, JSON.stringify(envelope));
    } catch (error) {
      this.logger.warn(
        `Failed to publish realtime event "${event.type}" to Redis: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  subscribe(handler: RealtimeEventHandler): () => void {
    this.handlers.add(handler);
    this.ensureRedisSubscriber();

    return () => {
      this.handlers.delete(handler);
    };
  }

  async onModuleDestroy(): Promise<void> {
    this.handlers.clear();
    const subscriber = this.subscriber;
    this.subscriber = null;
    if (!subscriber) {
      return;
    }

    try {
      await subscriber.unsubscribe(REALTIME_PUBSUB_CHANNEL);
      await subscriber.quit();
    } catch {
      subscriber.disconnect();
    }
  }

  private ensureRedisSubscriber(): void {
    if (this.subscriber) {
      return;
    }

    const client = this.redis.createBlockingClient();
    if (!client) {
      return;
    }

    this.subscriber = client;
    client.on("message", (channel: string, rawMessage: string) => {
      if (channel !== REALTIME_PUBSUB_CHANNEL) {
        return;
      }
      this.handlePubSubMessage(rawMessage);
    });

    void client.subscribe(REALTIME_PUBSUB_CHANNEL).catch((error: unknown) => {
      this.logger.warn(
        `Failed to subscribe to Redis channel "${REALTIME_PUBSUB_CHANNEL}": ${error instanceof Error ? error.message : String(error)}`,
      );
    });
  }

  private handlePubSubMessage(rawMessage: string): void {
    try {
      const parsed = JSON.parse(rawMessage) as Partial<PubSubEnvelope>;
      if (!parsed.event || parsed.originId === this.instanceId) {
        return;
      }
      this.dispatchLocally(parsed.event);
    } catch (error) {
      this.logger.warn(
        `Ignoring malformed realtime Pub/Sub payload: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  private dispatchLocally(event: RealtimeEvent): void {
    for (const handler of this.handlers) {
      void Promise.resolve(handler(event)).catch((error: unknown) => {
        this.logger.warn(
          `Realtime event handler failed for "${event.type}": ${error instanceof Error ? error.message : String(error)}`,
        );
      });
    }
  }
}
