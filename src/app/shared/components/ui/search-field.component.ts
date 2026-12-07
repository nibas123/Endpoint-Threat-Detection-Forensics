import { Component, Input, Output, EventEmitter } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-search-field',
  standalone: true,
  imports: [CommonModule, FormsModule, IconComponent],
  template: `
    <div class="relative flex items-center w-full">
      <span class="absolute left-2.5 text-ink-muted pointer-events-none flex items-center">
        <app-icon name="search" [size]="13"></app-icon>
      </span>
      <input
        type="text"
        [ngModel]="value"
        (ngModelChange)="valueChange.emit($event)"
        [placeholder]="placeholder"
        class="argus-input w-full pl-8 pr-7 py-1.5 text-xs" />
      <button
        *ngIf="value"
        type="button"
        (click)="valueChange.emit('')"
        aria-label="Clear search"
        class="absolute right-2 p-0.5 rounded text-ink-muted hover:text-ink-primary transition-colors">
        <app-icon name="x" [size]="12"></app-icon>
      </button>
    </div>
  `
})
export class SearchFieldComponent {
  @Input() value: string = '';
  @Input() placeholder: string = 'Filter...';
  @Output() valueChange = new EventEmitter<string>();
}
