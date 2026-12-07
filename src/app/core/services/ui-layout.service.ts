import { Injectable, signal } from '@angular/core';

@Injectable({
  providedIn: 'root'
})
export class UiLayoutService {
  private readonly SIDEBAR_KEY = 'argus_sidebar_collapsed';

  readonly sidebarCollapsed = signal<boolean>(this.readCollapsed());
  readonly mobileSidebarOpen = signal<boolean>(false);
  readonly settingsModalOpen = signal<boolean>(false);

  toggleSidebar(): void {
    const next = !this.sidebarCollapsed();
    this.sidebarCollapsed.set(next);
    try {
      localStorage.setItem(this.SIDEBAR_KEY, String(next));
    } catch {
      // Ignore
    }
  }

  toggleMobileSidebar(): void {
    this.mobileSidebarOpen.update(v => !v);
  }

  closeMobileSidebar(): void {
    this.mobileSidebarOpen.set(false);
  }

  openSettings(): void {
    this.settingsModalOpen.set(true);
  }

  closeSettings(): void {
    this.settingsModalOpen.set(false);
  }

  private readCollapsed(): boolean {
    try {
      return localStorage.getItem(this.SIDEBAR_KEY) === 'true';
    } catch {
      return false;
    }
  }
}
