import { Component, Input } from '@angular/core';
import { CommonModule } from '@angular/common';
import { IconComponent } from '../icon/icon.component';

interface YamlLine {
  indent: string;
  key: string;
  value: string;
  isComment: boolean;
  isListItem: boolean;
  raw: string;
}

@Component({
  selector: 'app-code-viewer',
  standalone: true,
  imports: [CommonModule, IconComponent],
  template: `
    <div class="rounded-md border border-line bg-surface-inset overflow-hidden">
      <div *ngIf="title || showCopy" class="px-3 py-1.5 border-b border-line bg-surface-secondary flex items-center justify-between gap-2">
        <span class="text-[11px] font-medium text-ink-secondary font-mono truncate">{{ title || language.toUpperCase() }}</span>
        <button
          *ngIf="showCopy"
          type="button"
          (click)="copy()"
          class="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium text-ink-secondary hover:text-ink-primary hover:bg-surface-hover transition-colors">
          <app-icon [name]="copied ? 'check' : 'copy'" [size]="12" [classNames]="copied ? 'text-severity-healthy' : ''"></app-icon>
          <span>{{ copied ? 'Copied' : 'Copy' }}</span>
        </button>
      </div>

      <!-- YAML Syntax Highlighted View -->
      <div *ngIf="language === 'yaml'; else plainCode" class="p-3 overflow-x-auto font-mono text-[11.5px] leading-relaxed select-all">
        <div *ngFor="let line of parsedYamlLines; let i = index" class="flex">
          <span class="w-7 shrink-0 text-right pr-3 select-none text-ink-muted text-[10.5px]">{{ i + 1 }}</span>
          <span *ngIf="line.isComment" class="text-ink-muted italic">{{ line.raw }}</span>
          <span *ngIf="!line.isComment && line.key" class="whitespace-pre">
            <span>{{ line.indent }}</span><span *ngIf="line.isListItem" class="text-ink-muted">- </span><span class="text-accent-text font-medium">{{ line.key }}</span><span class="text-ink-muted">:</span><span class="text-ink-primary">{{ line.value }}</span>
          </span>
          <span *ngIf="!line.isComment && !line.key" class="whitespace-pre text-ink-primary">{{ line.raw }}</span>
        </div>
      </div>

      <ng-template #plainCode>
        <div class="p-3 font-mono text-[11.5px] leading-relaxed text-ink-primary break-all select-all overflow-x-auto">{{ code }}</div>
      </ng-template>
    </div>
  `
})
export class CodeViewerComponent {
  @Input() code: string = '';
  @Input() language: 'yaml' | 'command' | 'hash' | 'text' = 'text';
  @Input() title: string = '';
  @Input() showCopy: boolean = true;

  copied = false;

  get parsedYamlLines(): YamlLine[] {
    if (!this.code) return [];
    return this.code.split('\n').map(raw => {
      const trimmed = raw.trim();
      if (trimmed.startsWith('#')) {
        return { indent: '', key: '', value: '', isComment: true, isListItem: false, raw };
      }
      const match = raw.match(/^(\s*)(-\s+)?([A-Za-z0-9_.-]+):(.*)$/);
      if (match) {
        return {
          indent: match[1] || '',
          isListItem: Boolean(match[2]),
          key: match[3],
          value: match[4] || '',
          isComment: false,
          raw
        };
      }
      return { indent: '', key: '', value: '', isComment: false, isListItem: false, raw };
    });
  }

  copy(): void {
    if (!this.code) return;
    navigator.clipboard?.writeText(this.code);
    this.copied = true;
    setTimeout(() => (this.copied = false), 1500);
  }
}
