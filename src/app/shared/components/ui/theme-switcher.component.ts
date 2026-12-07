import { Component, Input, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ThemeService, ThemePreference } from '../../../core/services/theme.service';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-theme-switcher',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div
      class="inline-flex items-center p-0.5 rounded-md bg-surface-secondary border border-line"
      role="group"
      aria-label="Theme preference">
      <button
        *ngFor="let opt of options"
        type="button"
        (click)="theme.setTheme(opt.value)"
        [title]="opt.label + ' theme'"
        [attr.aria-pressed]="theme.preference() === opt.value"
        class="inline-flex items-center gap-1.5 rounded px-2 py-1 text-[11px] font-medium transition-colors duration-150"
        [ngClass]="
          theme.preference() === opt.value
            ? 'bg-surface text-ink-primary border border-line shadow-sm'
            : 'text-ink-secondary hover:text-ink-primary border border-transparent'
        ">
        <app-icon [name]="opt.icon" [size]="12"></app-icon>
        <span *ngIf="!compact">{{ opt.label }}</span>
      </button>
    </div>
  `
})
export class ThemeSwitcherComponent {
  theme = inject(ThemeService);
  @Input() compact: boolean = false;

  options: { value: ThemePreference; label: string; icon: string }[] = [
    { value: 'light', label: 'Light', icon: 'sun' },
    { value: 'dark', label: 'Dark', icon: 'moon' },
    { value: 'system', label: 'System', icon: 'laptop' }
  ];
}
