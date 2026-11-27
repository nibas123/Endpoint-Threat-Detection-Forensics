import { Component } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule } from '@angular/router';
import { SidebarComponent } from './sidebar/sidebar.component';
import { HeaderComponent } from './header/header.component';
import { ToastContainerComponent } from '../../shared/components/toast-container/toast-container.component';

@Component({
  selector: 'app-layout',
  standalone: true,
  imports: [CommonModule, RouterModule, SidebarComponent, HeaderComponent, ToastContainerComponent],
  template: `
    <div class="flex h-screen w-screen overflow-hidden bg-background text-slate-100 font-sans antialiased">
      <!-- Persistent Sidebar (Normal 8 pages only, NO simulation link) -->
      <app-sidebar class="no-print"></app-sidebar>

      <!-- Main Content Area -->
      <div class="flex-1 flex flex-col h-screen min-w-0 overflow-hidden bg-[#090d16]">
        <!-- Persistent Top Header -->
        <app-header class="no-print"></app-header>

        <!-- Routed Views Container -->
        <main class="flex-1 overflow-y-auto p-6 md:p-8 space-y-6">
          <router-outlet></router-outlet>
        </main>
      </div>

      <!-- Toast Notifications Container -->
      <app-toast-container></app-toast-container>
    </div>
  `
})
export class LayoutComponent {}
