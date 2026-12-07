import { Component, Input, Output, EventEmitter } from '@angular/core';
import { CommonModule } from '@angular/common';
import { IconComponent } from '../icon/icon.component';

export interface ArgusTabItem {
  id: string;
  label: string;
  icon?: string;
  count?: number;
}

@Component({
  selector: 'app-tabs',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div
      role="tablist"
      class="flex flex-wrap sm:flex-nowrap items-center gap-1 border-b border-line sm:overflow-x-auto no-scrollbar">
      <button
        *ngFor="let tab of tabs"
        type="button"
        role="tab"
        [attr.aria-selected]="activeTab === tab.id"
        (click)="select(tab.id)"
        class="relative flex items-center gap-1.5 px-3 py-2.5 sm:py-2 min-h-[38px] text-xs font-medium whitespace-nowrap transition-colors duration-150 -mb-px border-b-2"
        [ngClass]="
          activeTab === tab.id
            ? 'border-accent text-ink-primary'
            : 'border-transparent text-ink-secondary hover:text-ink-primary'
        ">
        <app-icon
          *ngIf="tab.icon"
          [name]="tab.icon"
          [size]="14"
          [classNames]="activeTab === tab.id ? 'text-accent' : 'text-ink-muted'">
        </app-icon>
        <span>{{ tab.label }}</span>
        <span
          *ngIf="tab.count !== undefined"
          class="ml-0.5 px-1.5 py-0.2 rounded text-[10px] font-mono tabular-nums"
          [ngClass]="
            activeTab === tab.id
              ? 'bg-accent-soft text-accent-text'
              : 'bg-surface-secondary text-ink-secondary'
          ">
          {{ tab.count }}
        </span>
      </button>
    </div>
  `
})
export class TabsComponent {
  @Input({ required: true }) tabs: ArgusTabItem[] = [];
  @Input({ required: true }) activeTab: string = '';
  @Output() tabChange = new EventEmitter<string>();

  select(id: string): void {
    if (this.activeTab !== id) {
      this.tabChange.emit(id);
    }
  }
}
