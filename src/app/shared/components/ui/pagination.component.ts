import { Component, Input, Output, EventEmitter } from '@angular/core';
import { CommonModule } from '@angular/common';
import { IconComponent } from '../icon/icon.component';

@Component({
  selector: 'app-pagination',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div class="px-3.5 py-2.5 bg-surface-secondary border-t border-line flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs text-ink-secondary">
      <div class="tabular-nums">
        <ng-container *ngIf="totalItems > 0; else emptyRange">
          Showing <span class="font-medium text-ink-primary">{{ startItem }}</span>&ndash;<span class="font-medium text-ink-primary">{{ endItem }}</span> of
          <span class="font-medium text-ink-primary">{{ totalItems }}</span> {{ itemLabel }}
        </ng-container>
        <ng-template #emptyRange>No {{ itemLabel }} matching filters</ng-template>
      </div>

      <div class="flex items-center gap-1.5">
        <button
          type="button"
          [disabled]="currentPage <= 1"
          (click)="goTo(currentPage - 1)"
          class="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-line bg-surface text-ink-primary text-xs font-medium hover:bg-surface-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors">
          <app-icon name="chevron-left" [size]="13"></app-icon>
          <span>Prev</span>
        </button>

        <span class="px-2 font-mono text-[11px] text-ink-secondary tabular-nums">
          {{ currentPage }} / {{ totalPages }}
        </span>

        <button
          type="button"
          [disabled]="currentPage >= totalPages"
          (click)="goTo(currentPage + 1)"
          class="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-line bg-surface text-ink-primary text-xs font-medium hover:bg-surface-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors">
          <span>Next</span>
          <app-icon name="chevron-right" [size]="13"></app-icon>
        </button>
      </div>
    </div>
  `
})
export class PaginationComponent {
  @Input() currentPage: number = 1;
  @Input() pageSize: number = 10;
  @Input() totalItems: number = 0;
  @Input() itemLabel: string = 'records';
  @Output() pageChange = new EventEmitter<number>();

  get totalPages(): number {
    return Math.max(1, Math.ceil(this.totalItems / this.pageSize));
  }

  get startItem(): number {
    return this.totalItems === 0 ? 0 : (this.currentPage - 1) * this.pageSize + 1;
  }

  get endItem(): number {
    return Math.min(this.currentPage * this.pageSize, this.totalItems);
  }

  goTo(page: number): void {
    const clamped = Math.max(1, Math.min(this.totalPages, page));
    if (clamped !== this.currentPage) {
      this.pageChange.emit(clamped);
    }
  }
}
