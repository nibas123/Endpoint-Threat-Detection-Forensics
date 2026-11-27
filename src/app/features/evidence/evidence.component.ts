import { Component, inject, computed } from '@angular/core';
import { CommonModule } from '@angular/common';
import { FormsModule } from '@angular/forms';
import { RouterModule } from '@angular/router';
import { SecurityStateService } from '../../core/services/security-state.service';
import { IconComponent } from '../../shared/components/icon/icon.component';
import { ForensicEvidence, EvidenceCategory } from '../../core/models/security.models';

@Component({
  selector: 'app-evidence',
  standalone: true,
  imports: [CommonModule, FormsModule, RouterModule, IconComponent],
  template: `
    <div class="space-y-6">
      <!-- Page Header -->
      <div class="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-[#1a2538] pb-4">
        <div>
          <h1 class="text-xl font-bold text-slate-100 tracking-tight flex items-center gap-2.5">
            <app-icon name="database" [size]="22" classNames="text-sky-400"></app-icon>
            Digital Forensic Evidence Management
          </h1>
          <p class="text-xs text-slate-400 mt-1">
            Seized digital forensic artifacts, memory extracts, EVTX logs, and cryptographic SHA-256 integrity verification.
          </p>
        </div>

        <div class="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-amber-300 text-xs flex items-center gap-2">
          <app-icon name="alert-circle" [size]="14"></app-icon>
          <span>Hashes are demonstration values for simulated attack forensics.</span>
        </div>
      </div>

      <!-- Quick Metrics Grid -->
      <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Total Artifacts</span>
            <div class="text-xl font-bold font-mono text-slate-100 mt-0.5">{{ totalEvidence() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-slate-800 text-slate-300">
            <app-icon name="database" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Verified Integrities</span>
            <div class="text-xl font-bold font-mono text-emerald-400 mt-0.5">{{ verifiedCount() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-emerald-950/60 text-emerald-400 border border-emerald-800/40">
            <app-icon name="shield-check" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Executable Payloads</span>
            <div class="text-xl font-bold font-mono text-red-400 mt-0.5">{{ binaryCount() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-red-950/60 text-red-400 border border-red-800/40">
            <app-icon name="file-code" [size]="16"></app-icon>
          </div>
        </div>

        <div class="p-3.5 rounded-xl bg-[#0c1322] border border-[#1b263b] flex items-center justify-between">
          <div>
            <span class="text-xs text-slate-400">Event Log Archives</span>
            <div class="text-xl font-bold font-mono text-indigo-400 mt-0.5">{{ logCount() }}</div>
          </div>
          <div class="p-2 rounded-lg bg-indigo-950/60 text-indigo-400 border border-indigo-800/40">
            <app-icon name="terminal" [size]="16"></app-icon>
          </div>
        </div>
      </div>

      <!-- Filters & Search Toolbar -->
      <div class="p-4 rounded-xl bg-[#0c1322] border border-[#1b263b] flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3">
        <div class="relative flex-1 max-w-sm">
          <div class="absolute inset-y-0 left-0 pl-3 flex items-center pointer-events-none text-slate-400">
            <app-icon name="search" [size]="14"></app-icon>
          </div>
          <input 
            type="text" 
            [(ngModel)]="searchQuery" 
            placeholder="Search evidence ID, file name, SHA-256 hash, or host..."
            class="w-full pl-9 pr-3 py-1.5 bg-[#070b14] border border-[#1e2d47] focus:border-sky-500 rounded-lg text-xs text-slate-200 placeholder-slate-400 focus:outline-none">
        </div>

        <div class="flex flex-wrap items-center gap-2.5 text-xs">
          <!-- Type Filter -->
          <div class="flex items-center gap-1.5 bg-[#070b14] px-2.5 py-1 rounded-lg border border-[#1e2d47]">
            <span class="text-slate-400">Artifact Type:</span>
            <select 
              [(ngModel)]="typeFilter"
              class="bg-transparent text-slate-200 focus:outline-none cursor-pointer">
              <option value="ALL">All Artifact Types</option>
              <option value="Windows Event Logs">Windows Event Logs (.evtx)</option>
              <option value="Process Information">Process Information (.dmp)</option>
              <option value="File Metadata">File Metadata</option>
              <option value="Network Records">Network Records (.pcap)</option>
              <option value="Registry Information">Registry Information (.reg)</option>
              <option value="Suspicious Executables">Suspicious Executables (.exe)</option>
            </select>
          </div>
        </div>
      </div>

      <!-- Evidence Table -->
      <div class="rounded-xl bg-[#0c1322] border border-[#1b263b] shadow-sm overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs font-mono">
            <thead>
              <tr class="bg-[#080d17] border-b border-slate-800 text-slate-400 text-[11px] font-semibold tracking-wider font-sans">
                <th class="py-3.5 px-4">Evidence ID</th>
                <th class="py-3.5 px-4">Artifact Name &amp; Path</th>
                <th class="py-3.5 px-4">Artifact Category</th>
                <th class="py-3.5 px-4">Host</th>
                <th class="py-3.5 px-4">SHA-256 Integrity Hash</th>
                <th class="py-3.5 px-4">Collected Time</th>
                <th class="py-3.5 px-4">Integrity Status</th>
                <th class="py-3.5 px-4 text-right font-sans">Actions</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-800/60">
              <tr 
                *ngFor="let ev of filteredEvidence()" 
                (click)="selectedEvidence = ev"
                class="hover:bg-slate-800/40 transition-colors cursor-pointer group">
                <td class="py-3 px-4 font-bold text-sky-400 group-hover:underline">{{ ev.evidenceId }}</td>
                <td class="py-3 px-4 max-w-xs font-sans">
                  <div class="font-bold text-slate-100 group-hover:text-sky-200 truncate">{{ ev.fileName }}</div>
                  <div class="font-mono text-[10px] text-slate-400 truncate">{{ ev.filePath }}</div>
                </td>
                <td class="py-3 px-4 font-sans">
                  <span class="px-2 py-0.5 rounded bg-slate-800 text-slate-300 border border-slate-700 text-[10px]">
                    {{ ev.evidenceType }}
                  </span>
                </td>
                <td class="py-3 px-4 text-slate-300 font-bold">{{ ev.hostname }}</td>
                <td class="py-3 px-4 font-mono text-slate-400 text-[11px] truncate max-w-[150px]">
                  {{ ev.sha256Hash }}
                </td>
                <td class="py-3 px-4 text-slate-400 text-[11px] whitespace-nowrap">{{ ev.collectionTimestamp }}</td>
                <td class="py-3 px-4 font-sans">
                  <span class="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                    {{ ev.integrityStatus }}
                  </span>
                </td>
                <td class="py-3 px-4 text-right font-sans">
                  <button 
                    (click)="$event.stopPropagation(); state.verifyEvidenceIntegrity(ev.id)"
                    class="px-2 py-1 rounded bg-[#070b14] hover:bg-slate-800 text-slate-300 text-[11px] border border-slate-800 transition-colors">
                    Verify Hash
                  </button>
                </td>
              </tr>

              <tr *ngIf="filteredEvidence().length === 0">
                <td colspan="8" class="py-12 text-center text-slate-400 text-xs font-sans">
                  <app-icon name="search" [size]="24" classNames="mx-auto mb-2 text-slate-400"></app-icon>
                  No evidence records match the query.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Evidence Detail Modal -->
      <div 
        *ngIf="selectedEvidence" 
        class="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
        <div class="bg-[#0e1626] border border-[#253755] rounded-xl max-w-2xl w-full shadow-2xl overflow-hidden max-h-[90vh] flex flex-col">
          <!-- Modal Header -->
          <div class="p-4 border-b border-slate-800 flex items-center justify-between bg-[#090d16]">
            <div class="flex items-center gap-2">
              <app-icon name="database" [size]="16" classNames="text-sky-400"></app-icon>
              <h3 class="text-sm font-semibold text-slate-100 font-mono">{{ selectedEvidence.evidenceId }} – {{ selectedEvidence.fileName }}</h3>
            </div>
            <button (click)="selectedEvidence = null" class="text-slate-400 hover:text-slate-100">
              <app-icon name="x" [size]="16"></app-icon>
            </button>
          </div>

          <!-- Modal Body -->
          <div class="p-5 overflow-y-auto space-y-4 text-xs font-sans">
            <!-- Metadata Grid -->
            <div class="grid grid-cols-2 gap-3 p-3 rounded-lg bg-[#070b14] border border-slate-800 font-mono text-[11px]">
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Evidence Category</span>
                <span class="text-slate-200 font-semibold">{{ selectedEvidence.evidenceType }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Originating Hostname</span>
                <span class="text-sky-400 font-semibold">{{ selectedEvidence.hostname }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Collection Timestamp</span>
                <span class="text-slate-200">{{ selectedEvidence.collectionTimestamp }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">File Size on Disk</span>
                <span class="text-slate-200">{{ selectedEvidence.fileSize }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Collection Source Tool</span>
                <span class="text-slate-200">{{ selectedEvidence.collectionSource }}</span>
              </div>
              <div>
                <span class="text-slate-400 block text-[10px] font-sans">Associated Case Number</span>
                <a [routerLink]="['/investigations', selectedEvidence.incidentId]" class="text-sky-300 hover:underline">
                  {{ selectedEvidence.incidentId }}
                </a>
              </div>
            </div>

            <!-- Absolute Disk File Path -->
            <div>
              <label class="block text-slate-400 font-semibold mb-1">Original Forensic Path on Endpoint</label>
              <div class="p-2.5 rounded-lg bg-black/40 border border-slate-800 font-mono text-slate-200 select-all">
                {{ selectedEvidence.filePath }}
              </div>
            </div>

            <!-- Cryptographic SHA-256 Hash Container -->
            <div>
              <div class="flex items-center justify-between mb-1">
                <label class="text-slate-400 font-semibold flex items-center gap-1.5">
                  <app-icon name="hash" [size]="13" classNames="text-sky-400"></app-icon>
                  <span>Cryptographic SHA-256 Digest</span>
                </label>
                <button 
                  (click)="copyHash(selectedEvidence.sha256Hash)"
                  class="text-[11px] text-sky-400 hover:text-sky-300 flex items-center gap-1">
                  <app-icon name="copy" [size]="12"></app-icon>
                  <span>Copy Hash</span>
                </button>
              </div>
              <div class="p-3 rounded-lg bg-black/60 border border-slate-800 font-mono text-xs text-sky-300 break-all select-all">
                {{ selectedEvidence.sha256Hash }}
              </div>
            </div>

            <!-- Notes & Integrity Notice -->
            <div class="p-3 rounded-lg bg-[#070b14] border border-slate-800 text-xs">
              <strong class="text-slate-300">Artifact Notes:</strong>
              <p class="text-slate-400 mt-0.5">{{ selectedEvidence.artifactNotes }}</p>
              <div class="mt-2 text-[10px] text-amber-400/90 border-t border-slate-800 pt-1.5 font-mono">
                NOTICE: Demonstration integrity hash. In this simulated frontend environment, hashes represent mock cryptographic values.
              </div>
            </div>
          </div>

          <!-- Modal Footer -->
          <div class="p-3 bg-[#090d16] border-t border-slate-800 flex justify-between items-center">
            <button 
              (click)="state.verifyEvidenceIntegrity(selectedEvidence.id)"
              class="px-3.5 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-medium text-xs flex items-center gap-1.5 transition-colors">
              <app-icon name="shield-check" [size]="14"></app-icon>
              <span>Recalculate Integrity</span>
            </button>
            <button 
              (click)="selectedEvidence = null"
              class="px-4 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium">
              Close
            </button>
          </div>
        </div>
      </div>
    </div>
  `
})
export class EvidenceComponent {
  state = inject(SecurityStateService);

  searchQuery = '';
  typeFilter = 'ALL';
  selectedEvidence: ForensicEvidence | null = null;

  totalEvidence = computed(() => this.state.evidence().length);
  verifiedCount = computed(() => this.state.evidence().filter(e => e.integrityStatus.includes('Verified')).length);
  binaryCount = computed(() => this.state.evidence().filter(e => e.evidenceType === 'Suspicious Executables').length);
  logCount = computed(() => this.state.evidence().filter(e => e.evidenceType === 'Windows Event Logs').length);

  filteredEvidence = computed(() => {
    let list = this.state.evidence();
    const q = this.searchQuery.toLowerCase().trim();

    if (q) {
      list = list.filter(e => 
        e.fileName.toLowerCase().includes(q) ||
        e.evidenceId.toLowerCase().includes(q) ||
        e.sha256Hash.toLowerCase().includes(q) ||
        e.hostname.toLowerCase().includes(q) ||
        e.filePath.toLowerCase().includes(q)
      );
    }

    if (this.typeFilter !== 'ALL') {
      list = list.filter(e => e.evidenceType === this.typeFilter);
    }

    return list;
  });

  copyHash(hash: string): void {
    navigator.clipboard.writeText(hash);
    this.state.showToast('Copied SHA-256 Hash', 'Hash copied to clipboard.', 'success');
  }
}
