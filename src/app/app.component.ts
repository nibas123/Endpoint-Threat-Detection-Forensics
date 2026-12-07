import { Component, OnInit } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule } from '@angular/router';
import { environment } from '../environments/environment';

@Component({
  selector: 'app-root',
  standalone: true,
  imports: [CommonModule, RouterModule],
  template: `<router-outlet></router-outlet>`
})
export class AppComponent implements OnInit {
  title = 'ARGUS | Endpoint Security & Forensics';

  ngOnInit(): void {
    this.verifyLatestVersion();
  }

  /**
   * Checks the uncached version manifest once on startup so returning users with
   * stale cached entrypoints automatically fetch the latest deployment bundle.
   */
  private async verifyLatestVersion(): Promise<void> {
    if (typeof window === 'undefined' || typeof fetch === 'undefined') return;
    try {
      const res = await fetch(`version.json?t=${Date.now()}`, { cache: 'no-store' });
      if (!res.ok) return;
      const manifest = (await res.json()) as { version?: string };
      const remoteVersion = manifest?.version;
      if (
        remoteVersion &&
        remoteVersion !== environment.appVersion &&
        sessionStorage.getItem('argus_reloaded_for') !== remoteVersion
      ) {
        sessionStorage.setItem('argus_reloaded_for', remoteVersion);
        if ('caches' in window) {
          const keys = await caches.keys();
          await Promise.all(keys.map(k => caches.delete(k)));
        }
        window.location.reload();
      }
    } catch {
      // Ignore network/offline version check failures
    }
  }
}
