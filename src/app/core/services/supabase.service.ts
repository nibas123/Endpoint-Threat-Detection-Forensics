import { Injectable, signal } from '@angular/core';
import { createClient, SupabaseClient } from '@supabase/supabase-js';
import { environment } from '../../../environments/environment';

@Injectable({
  providedIn: 'root'
})
export class SupabaseService {
  readonly client: SupabaseClient;
  readonly isConnected = signal<boolean>(false);
  readonly lastSyncAt = signal<string | null>(null);
  readonly lastError = signal<string | null>(null);

  constructor() {
    this.client = createClient(
      environment.supabase.url,
      environment.supabase.publishableKey,
      {
        auth: {
          persistSession: true,
          autoRefreshToken: true,
          detectSessionInUrl: false
        },
        realtime: {
          params: {
            eventsPerSecond: 10
          }
        }
      }
    );
  }

  markSynced(): void {
    this.isConnected.set(true);
    this.lastError.set(null);
    this.lastSyncAt.set(new Date().toLocaleTimeString('en-US', { hour12: false }));
  }

  markError(message: string): void {
    this.lastError.set(message);
  }
}
