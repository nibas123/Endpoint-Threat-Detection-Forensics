import { Component, inject } from '@angular/core';
import { CommonModule } from '@angular/common';
import { RouterModule } from '@angular/router';
import { SidebarComponent } from './sidebar/sidebar.component';
import { HeaderComponent } from './header/header.component';
import { ToastContainerComponent } from '../../shared/components/toast-container/toast-container.component';
import { ThemeService } from '../services/theme.service';

@Component({
  selector: 'app-layout',
  standalone: true,
  imports: [CommonModule, RouterModule, SidebarComponent, HeaderComponent, ToastContainerComponent],
  template: `
    <div class="flex h-screen w-screen overflow-hidden bg-app text-ink-primary font-sans antialiased">
      <!-- Persistent Sidebar -->
      <app-sidebar class="no-print"></app-sidebar>

      <!-- Main Content Shell -->
      <div class="flex-1 flex flex-col h-screen min-w-0 overflow-hidden bg-app">
        <app-header class="no-print"></app-header>

        <main class="flex-1 overflow-y-auto overflow-x-hidden px-4 py-5 sm:px-6 lg:px-8">
          <div class="max-w-[1440px] mx-auto min-w-0">
            <router-outlet></router-outlet>
          </div>
        </main>
      </div>

      <app-toast-container></app-toast-container>
    </div>
  `
})
export class LayoutComponent {
  // Ensure ThemeService initializes immediately with root shell
  private _theme = inject(ThemeService);
}
