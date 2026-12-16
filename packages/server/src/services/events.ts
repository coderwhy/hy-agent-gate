export interface GateEvent {
  type:
    | "grant.created"
    | "grant.approved"
    | "grant.rejected"
    | "grant.revoked"
    | "env.revoked"
    | "proxy.budget_exceeded";
  timestamp: string;
  data: Record<string, unknown>;
}

type Listener = (event: GateEvent) => void;

export class GateEventBus {
  private listeners = new Set<Listener>();

  subscribe(listener: Listener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  emit(type: GateEvent["type"], data: Record<string, unknown>): void {
    const event: GateEvent = {
      type,
      timestamp: new Date().toISOString(),
      data,
    };
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Ignore individual listener errors so broadcasts stay reliable
      }
    }
  }
}
