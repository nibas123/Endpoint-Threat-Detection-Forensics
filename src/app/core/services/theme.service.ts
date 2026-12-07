import { Injectable, signal, computed, effect } from '@angular/core';

export type ThemePreference = 'light' | 'dark' | 'system';
export type ResolvedTheme = 'light' | 'dark';

@Injectable({
  providedIn: 'root'
})
export class ThemeService {
  private readonly STORAGE_KEY = 'argus_theme_preference';
  private mediaQuery = typeof window !== 'undefined' && window.matchMedia
    ? window.matchMedia('(prefers-color-scheme: dark)')
    : null;

  readonly preference = signal<ThemePreference>(this.readInitialPreference());
  private readonly systemIsDark = signal<boolean>(this.mediaQuery ? this.mediaQuery.matches : true);

  readonly resolvedTheme = computed<ResolvedTheme>(() => {
    const pref = this.preference();
    if (pref === 'system') {
      return this.systemIsDark() ? 'dark' : 'light';
    }
    return pref;
  });

  readonly isDark = computed<boolean>(() => this.resolvedTheme() === 'dark');

  constructor() {
    if (this.mediaQuery) {
      const listener = (e: MediaQueryListEvent) => {
        this.systemIsDark.set(e.matches);
      };
      if (this.mediaQuery.addEventListener) {
        this.mediaQuery.addEventListener('change', listener);
      } else {
        this.mediaQuery.addListener(listener);
      }
    }

    effect(() => {
      const theme = this.resolvedTheme();
      this.applyThemeToDom(theme);
    });
  }

  setTheme(pref: ThemePreference): void {
    this.preference.set(pref);
    try {
      localStorage.setItem(this.STORAGE_KEY, pref);
    } catch {
      // Ignore storage errors in restricted environments
    }
  }

  cycleTheme(): void {
    const order: ThemePreference[] = ['dark', 'light', 'system'];
    const idx = order.indexOf(this.preference());
    this.setTheme(order[(idx + 1) % order.length]);
  }

  private readInitialPreference(): ThemePreference {
    try {
      const saved = localStorage.getItem(this.STORAGE_KEY);
      if (saved === 'light' || saved === 'dark' || saved === 'system') {
        return saved;
      }
    } catch {
      // Ignore
    }
    return 'system';
  }

  private applyThemeToDom(theme: ResolvedTheme): void {
    if (typeof document === 'undefined') return;
    const root = document.documentElement;
    root.classList.remove('light', 'dark');
    root.classList.add(theme);
    root.style.colorScheme = theme;
    root.setAttribute('data-theme', theme);
  }
}
