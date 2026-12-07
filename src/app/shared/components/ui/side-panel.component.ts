import { Component, Input, Output, EventEmitter, HostListener } from '@angular/core';
import { CommonModule } from '@angular/common';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-side-panel',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div
      *ngIf="open"
      class="fixed inset-0 z-50 flex justify-end"
      role="dialog"
      aria-modal="true">
      <!-- Backdrop -->
      <div
        (click)="close.emit()"
        class="fixed inset-0 transition-opacity animate-argus-fade"
        style="background-color: var(--bg-overlay);">
      </div>

      <!-- Drawer Panel -->
      <aside
        class="relative z-10 h-full w-full bg-surface border-l border-line flex flex-col animate-argus-drawer"
        [ngClass]="widthClass"
        style="box-shadow: var(--shadow-popover);">
        <!-- Header -->
        <div class="px-5 py-3.5 border-b border-line bg-surface-secondary flex items-start justify-between gap-3 shrink-0">
          <div class="min-w-0">
            <div *ngIf="subtitle" class="text-[11px] font-mono text-ink-secondary truncate mb-0.5">
              {{ subtitle }}
            </div>
            <h3 class="text-sm font-semibold text-ink-primary truncate">{{ title }}</h3>
          </div>
          <button
            type="button"
            (click)="close.emit()"
            title="Close inspector (ESC)"
            class="p-1.5 rounded text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors shrink-0">
            <app-icon name="x" [size]="15"></app-icon>
          </button>
        </div>

        <!-- Scrollable Body -->
        <div class="flex-1 overflow-y-auto p-5 space-y-5">
          <ng-content></ng-content>
        </div>

        <!-- Optional Footer -->
        <div *ngIf="hasFooter" class="px-5 py-3 border-t border-line bg-surface-secondary shrink-0">
          <ng-content select="[panel-footer]"></ng-content>
        </div>
      </aside>
    </div>
  `
})
export class SidePanelComponent {
  @Input() open: boolean = false;
  @Input() title: string = '';
  @Input() subtitle: string = '';
  @Input() size: 'md' | 'lg' | 'xl' = 'lg';
  @Input() hasFooter: boolean = true;
  @Output() close = new EventEmitter<void>();

  get widthClass(): string {
    switch (this.size) {
      case 'md':
        return 'max-w-md';
      case 'xl':
        return 'max-w-3xl';
      default:
        return 'max-w-xl';
    }
  }

  @HostListener('document:keydown.escape')
  onEscape(): void {
    if (this.open) {
      this.close.emit();
    }
  }
}
