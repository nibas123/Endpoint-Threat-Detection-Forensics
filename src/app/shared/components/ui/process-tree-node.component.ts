import { Component, Input, Output, EventEmitter } from '@angular/core';
import { CommonModule } from '@angular/common';
import { ProcessNode } from '../../../core/models/security.models';
import { IconComponent } from '../icon/icon.component';
import { SeverityBadgeComponent } from './severity-badge.component';

@Component({
  selector: 'app-process-tree-node',
  standalone: true,
  imports: [CommonModule, IconComponent, SeverityBadgeComponent],
  template: `
    <div class="relative">
      <div
        (click)="onSelect()"
        class="p-3 rounded-md border transition-colors duration-150 cursor-pointer"
        [ngClass]="
          isSelected
            ? 'bg-accent-soft border-accent-border'
            : (node.isSuspicious
                ? 'bg-surface border-[color:var(--sev-critical-border)] hover:bg-surface-hover'
                : 'bg-surface border-line hover:bg-surface-hover')
        ">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2 min-w-0">
            <button
              *ngIf="hasChildren"
              type="button"
              (click)="toggleExpand($event)"
              [title]="expanded ? 'Collapse subtree' : 'Expand subtree'"
              class="p-0.5 rounded hover:bg-surface-secondary text-ink-secondary transition-colors">
              <app-icon [name]="expanded ? 'chevron-down' : 'chevron-right'" [size]="13"></app-icon>
            </button>
            <span *ngIf="!hasChildren" class="w-4 inline-block"></span>

            <span
              class="w-2 h-2 rounded-full shrink-0"
              [style.backgroundColor]="node.isSuspicious ? 'var(--sev-critical-dot)' : 'var(--sev-info-dot)'">
            </span>

            <span class="font-mono text-xs font-semibold text-ink-primary">
              {{ node.processName }}
            </span>

            <span class="font-mono text-[11px] px-1.5 py-0.2 rounded bg-surface-secondary border border-line text-ink-secondary tabular-nums">
              PID {{ node.processId }}
            </span>

            <span class="font-mono text-[11px] text-ink-muted tabular-nums">
              PPID {{ node.parentProcessId }}
            </span>
          </div>

          <div class="flex items-center gap-2 shrink-0">
            <span class="font-mono text-[11px] text-ink-secondary tabular-nums">{{ node.startTime }}</span>
            <app-severity-badge
              *ngIf="node.threatLevel && node.threatLevel !== 'Benign'"
              [severity]="node.threatLevel">
            </app-severity-badge>
            <span
              *ngIf="!node.threatLevel || node.threatLevel === 'Benign'"
              class="text-[11px] text-ink-muted px-1.5 py-0.5 rounded bg-surface-secondary border border-line-subtle">
              Benign
            </span>
          </div>
        </div>

        <div class="mt-2 ml-6 font-mono text-[11px] text-ink-secondary bg-surface-inset px-2.5 py-1.5 rounded border border-line-subtle break-all select-all">
          {{ node.commandLine }}
        </div>
      </div>

      <!-- Children -->
      <div
        *ngIf="hasChildren && expanded"
        class="ml-5 pl-4 mt-2 space-y-2 border-l border-line">
        <app-process-tree-node
          *ngFor="let child of node.children"
          [node]="child"
          [depth]="depth + 1"
          [selectedPid]="selectedPid"
          (selectNode)="selectNode.emit($event)">
        </app-process-tree-node>
      </div>
    </div>
  `
})
export class ProcessTreeNodeComponent {
  @Input({ required: true }) node!: ProcessNode;
  @Input() depth: number = 0;
  @Input() selectedPid: number | null = null;
  @Output() selectNode = new EventEmitter<ProcessNode>();

  expanded = true;

  get hasChildren(): boolean {
    return Boolean(this.node.children && this.node.children.length > 0);
  }

  get isSelected(): boolean {
    return this.selectedPid === this.node.processId;
  }

  toggleExpand(event: Event): void {
    event.stopPropagation();
    this.expanded = !this.expanded;
  }

  onSelect(): void {
    this.selectNode.emit(this.node);
  }
}
