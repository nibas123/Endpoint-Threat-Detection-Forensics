import { Component, Input, Output, EventEmitter, HostListener } from '@angular/core';
import { CommonModule } from '@angular/common';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-modal',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div
      *ngIf="open"
      class="fixed inset-0 z-50 flex items-center justify-center p-4"
      role="dialog"
      aria-modal="true">
      <div
        (click)="close.emit()"
        class="fixed inset-0 animate-argus-fade"
        style="background-color: var(--bg-overlay);">
      </div>

      <div
        class="relative z-10 w-full bg-surface border border-line rounded-lg overflow-hidden max-h-[88vh] flex flex-col animate-argus-slide-up"
        [ngClass]="size === 'lg' ? 'max-w-2xl' : 'max-w-md'"
        style="box-shadow: var(--shadow-popover);">
        <div class="px-4 py-3 border-b border-line bg-surface-secondary flex items-center justify-between gap-3">
          <div class="flex items-center gap-2 min-w-0">
            <app-icon *ngIf="icon" [name]="icon" [size]="15" classNames="text-accent shrink-0"></app-icon>
            <h3 class="text-sm font-semibold text-ink-primary truncate">{{ title }}</h3>
          </div>
          <button
            type="button"
            (click)="close.emit()"
            aria-label="Close modal"
            class="p-1 rounded text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors">
            <app-icon name="x" [size]="15"></app-icon>
          </button>
        </div>

        <div class="p-4 overflow-y-auto space-y-4 text-xs text-ink-primary">
          <ng-content></ng-content>
        </div>
      </div>
    </div>
  `
})
export class ModalComponent {
  @Input() open: boolean = false;
  @Input() title: string = '';
  @Input() icon: string = '';
  @Input() size: 'md' | 'lg' = 'md';
  @Output() close = new EventEmitter<void>();

  @HostListener('document:keydown.escape')
  onEscape(): void {
    if (this.open) {
      this.close.emit();
    }
  }
}
