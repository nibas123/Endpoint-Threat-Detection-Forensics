import { Injectable, signal } from '@angular/core';
import { Router } from '@angular/router';

export interface AuthUser {
  username: string;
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

  // Hardcoded Investigator Credentials
  private readonly VALID_CREDENTIALS = [
    {
      username: 'aarya',
      password: 'password123',
      user: {
        username: 'aarya',
        displayName: 'Aarya',
        role: 'Lead Forensic Investigator',
        clearanceLevel: 'Top Secret / Special Access (TS-SCI)',
        department: 'Digital Forensics & Incident Response (DFIR)',
        avatarInitials: 'AS'
      }
    },
    {
      username: 'aarya',
      password: 'argus2026',
      user: {
        username: 'aarya',
        displayName: 'Aarya',
        role: 'Lead Forensic Investigator',
        clearanceLevel: 'Top Secret / Special Access (TS-SCI)',
        department: 'Digital Forensics & Incident Response (DFIR)',
        avatarInitials: 'AS'
      }
    },
    {
      username: 'admin',
      password: 'admin',
      user: {
        username: 'admin',
        displayName: 'Aarya (Admin)',
        role: 'SOC Platform Administrator',
        clearanceLevel: 'Tier 3 SOC Analyst',
        department: 'Security Operations Center',
        avatarInitials: 'AA'
      }
    }
  ];

  readonly currentUser = signal<AuthUser | null>(this.getStoredUser());
  readonly isAuthenticated = signal<boolean>(this.getStoredUser() !== null);

  constructor(private router: Router) {}

  login(usernameInput: string, passwordInput: string): { success: boolean; message?: string } {
    const trimmedUser = usernameInput.trim().toLowerCase();
    const match = this.VALID_CREDENTIALS.find(
      c => c.username.toLowerCase() === trimmedUser && c.password === passwordInput
    );

    if (match) {
      this.currentUser.set(match.user);
      this.isAuthenticated.set(true);
      try {
        localStorage.setItem(this.STORAGE_KEY, JSON.stringify(match.user));
      } catch (e) {
        // Fallback for storage restrictions
      }
      return { success: true };
    }

    return { 
      success: false, 
      message: 'Invalid analyst credentials. Check username and security clearance key.' 
    };
  }

  logout(): void {
    this.currentUser.set(null);
    this.isAuthenticated.set(false);
    try {
      localStorage.removeItem(this.STORAGE_KEY);
    } catch (e) {
      // Ignore
    }
    this.router.navigate(['/login']);
  }

  private getStoredUser(): AuthUser | null {
    try {
      const stored = localStorage.getItem(this.STORAGE_KEY);
      if (stored) {
        return JSON.parse(stored);
      }
    } catch (e) {
      // Ignore
    }
    return null;
  }
}
