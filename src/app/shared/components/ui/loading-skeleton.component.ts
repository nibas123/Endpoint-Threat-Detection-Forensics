import { Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';

@Component({
  selector: 'app-loading-skeleton',
  standalone: true,
  imports: [CommonModule],
  template: `
    <div *ngIf="variant === 'table'" class="argus-table-wrap divide-y divide-line-subtle animate-pulse">
      <div class="h-8 bg-surface-secondary px-4 flex items-center gap-4">
        <div class="h-2.5 w-24 rounded bg-line"></div>
        <div class="h-2.5 w-32 rounded bg-line"></div>
        <div class="h-2.5 w-20 rounded bg-line"></div>
      </div>
      <div *ngFor="let r of rowArray" class="h-11 px-4 flex items-center justify-between gap-4">
        <div class="h-3 w-28 rounded bg-surface-secondary"></div>
        <div class="h-3 w-48 rounded bg-surface-secondary"></div>
        <div class="h-3 w-20 rounded bg-surface-secondary"></div>
        <div class="h-4 w-16 rounded bg-surface-secondary"></div>
      </div>
    </div>

    <div *ngIf="variant === 'metrics'" class="grid grid-cols-2 md:grid-cols-6 gap-3 animate-pulse">
      <div *ngFor="let r of [1,2,3,4,5,6]" class="argus-panel p-3 space-y-2">
        <div class="h-2.5 w-20 rounded bg-surface-secondary"></div>
        <div class="h-5 w-12 rounded bg-line"></div>
      </div>
    </div>

    <div *ngIf="variant === 'panel'" class="argus-panel p-4 space-y-3 animate-pulse">
      <div class="h-3.5 w-40 rounded bg-line"></div>
      <div class="h-3 w-full rounded bg-surface-secondary"></div>
      <div class="h-3 w-4/5 rounded bg-surface-secondary"></div>
    </div>
  `
})
export class LoadingSkeletonComponent {
  @Input() variant: 'table' | 'panel' | 'metrics' = 'table';
  @Input() rows: number = 5;

  get rowArray(): number[] {
    return Array.from({ length: this.rows }, (_, i) => i);
  }
}
