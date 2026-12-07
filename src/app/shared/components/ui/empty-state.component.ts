import { Component, Input, Output, EventEmitter } from '@angular/core';
import { CommonModule } from '@angular/common';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-empty-state',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div class="py-10 px-6 text-center flex flex-col items-center justify-center">
      <div class="w-9 h-9 rounded-md bg-surface-secondary border border-line flex items-center justify-center text-ink-secondary mb-3">
        <app-icon [name]="icon" [size]="18"></app-icon>
      </div>
      <p class="text-sm font-medium text-ink-primary">{{ title }}</p>
      <p *ngIf="description" class="text-xs text-ink-secondary mt-1 max-w-sm leading-relaxed">{{ description }}</p>
      <button
        *ngIf="actionLabel"
        type="button"
        (click)="action.emit()"
        class="mt-3.5 px-3 py-1.5 rounded border border-line bg-surface hover:bg-surface-hover text-xs font-medium text-ink-primary transition-colors">
        {{ actionLabel }}
      </button>
    </div>
  `
})
export class EmptyStateComponent {
  @Input() icon: string = 'search';
  @Input() title: string = 'No matching records';
  @Input() description: string = '';
  @Input() actionLabel: string = '';
  @Output() action = new EventEmitter<void>();
}
