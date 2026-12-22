import { Injectable, inject, signal } from '@angular/core';
import { Router } from '@angular/router';
import { User } from '@supabase/supabase-js';
import { SupabaseService } from './supabase.service';

export interface AuthUser {
  id?: string;
  username: string;
  email?: string;
  displayName: string;
  role: string;
  clearanceLevel: string;
  department: string;
  avatarInitials: string;
}

@Injectable({
  providedIn: 'root'
})
export class AuthService {
  private readonly STORAGE_KEY = 'argus_session_user';
  private readonly SUPABASE_TOKEN_KEY = 'sb-xyezqajnjmnlfqjlylbk-auth-token';
  private supabase = inject(SupabaseService);
  private router = inject(Router);

  readonly currentUser = signal<AuthUser | null>(this.getStoredUser());
  readonly isAuthenticated = signal<boolean>(this.hasValidLocalSession());

  constructor() {
    this.restoreSupabaseSession();

    this.supabase.client.auth.onAuthStateChange((_event, session) => {
      if (session?.user) {
        const mapped = this.mapSupabaseUser(session.user);
        this.persistUser(mapped);
      } else if (_event === 'SIGNED_OUT') {
        this.clearStoredUser();
      }
    });
  }

  async login(usernameInput: string, passwordInput: string): Promise<{ success: boolean; message?: string }> {
    const email = this.resolveEmail(usernameInput);
    const { data, error } = await this.supabase.client.auth.signInWithPassword({
      email,
      password: passwordInput
    });

    if (error || !data.user) {
      return {
        success: false,
        message: 'Invalid analyst credentials. Verify your username and clearance passkey.'
      };
    }

    const mapped = this.mapSupabaseUser(data.user);
    this.persistUser(mapped);
    return { success: true };
  }

  async logout(): Promise<void> {
    try {
      await this.supabase.client.auth.signOut();
    } catch {
      // Proceed with local cleanup even if network call fails
    }
    this.clearStoredUser();
    this.router.navigate(['/login']);
  }

  private async restoreSupabaseSession(): Promise<void> {
    try {
      const { data } = await this.supabase.client.auth.getSession();
      if (data.session?.user) {
        this.persistUser(this.mapSupabaseUser(data.session.user));
      } else if (this.isAuthenticated()) {
        this.clearStoredUser();
      }
    } catch {
      // Keep existing state if offline
    }
  }

  private resolveEmail(input: string): string {
    const trimmed = input.trim().toLowerCase();
    if (trimmed.includes('@')) {
      return trimmed;
    }
    return `${trimmed}@argus.sec`;
  }

  private mapSupabaseUser(user: User): AuthUser {
    const meta = (user.user_metadata || {}) as Record<string, string>;
    const appMeta = (user.app_metadata || {}) as Record<string, string>;
    const username = (user.email || 'analyst').split('@')[0];
    const displayName = meta['display_name'] || (username.charAt(0).toUpperCase() + username.slice(1));

    return {
      id: user.id,
      username,
      email: user.email,
      displayName,
      role: appMeta['role'] || 'Lead Forensic Investigator',
      clearanceLevel: appMeta['clearance_level'] || 'Top Secret / Special Access (TS-SCI)',
      department: meta['department'] || 'Digital Forensics & Incident Response (DFIR)',
      avatarInitials: meta['avatar_initials'] || displayName.slice(0, 2).toUpperCase()
    };
  }

  private persistUser(user: AuthUser): void {
    this.currentUser.set(user);
    this.isAuthenticated.set(true);
    try {
      localStorage.setItem(this.STORAGE_KEY, JSON.stringify(user));
    } catch {
      // Ignore storage quota errors
    }
  }

  private clearStoredUser(): void {
    this.currentUser.set(null);
    this.isAuthenticated.set(false);
    try {
      localStorage.removeItem(this.STORAGE_KEY);
    } catch {
      // Ignore
    }
  }

  private hasValidLocalSession(): boolean {
    try {
      return (
        this.getStoredUser() !== null &&
        localStorage.getItem(this.SUPABASE_TOKEN_KEY) !== null
      );
    } catch {
      return false;
    }
  }

  private getStoredUser(): AuthUser | null {
    try {
      const stored = localStorage.getItem(this.STORAGE_KEY);
      if (stored) {
        return JSON.parse(stored);
      }
    } catch {
      // Ignore
    }
    return null;
  }
}
