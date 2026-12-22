import { Routes } from '@angular/router';
import { LayoutComponent } from './core/layout/layout.component';
import { authGuard, loginGuard } from './core/guards/auth.guard';

export const routes: Routes = [
  {
    path: 'login',
    loadComponent: () => import('./features/auth/login.component').then(m => m.LoginComponent),
    canActivate: [loginGuard],
    title: 'ARGUS | Investigator Authentication'
  },
  {
    path: '',
    component: LayoutComponent,
    canActivate: [authGuard],
    children: [
      {
        path: '',
        loadComponent: () => import('./features/overview/overview.component').then(m => m.OverviewComponent),
        title: 'ARGUS | SOC Overview'
      },
      {
        path: 'endpoints',
        loadComponent: () => import('./features/endpoints/endpoints.component').then(m => m.EndpointsComponent),
        title: 'ARGUS | Endpoints'
      },
      {
        path: 'endpoints/:id',
        loadComponent: () => import('./features/endpoints/endpoint-detail/endpoint-detail.component').then(m => m.EndpointDetailComponent),
        title: 'ARGUS | Endpoint Details'
      },
      {
        path: 'events',
        loadComponent: () => import('./features/events/events.component').then(m => m.EventsComponent),
        title: 'ARGUS | Security Telemetry'
      },
      {
        path: 'rules',
        loadComponent: () => import('./features/rules/rules.component').then(m => m.RulesComponent),
        title: 'ARGUS | Sigma Rules'
      },
      {
        path: 'incidents',
        loadComponent: () => import('./features/incidents/incidents.component').then(m => m.IncidentsComponent),
        title: 'ARGUS | Incidents'
      },
      {
        path: 'investigations',
        redirectTo: 'investigations/inc-001',
        pathMatch: 'full'
      },
      {
        path: 'investigations/:id',
        loadComponent: () => import('./features/investigations/investigation-workspace.component').then(m => m.InvestigationWorkspaceComponent),
        title: 'ARGUS | Investigation Workspace'
      },
      {
        path: 'evidence',
        loadComponent: () => import('./features/evidence/evidence.component').then(m => m.EvidenceComponent),
        title: 'ARGUS | Forensic Evidence'
      },
      {
        path: 'reports',
        loadComponent: () => import('./features/reports/reports.component').then(m => m.ReportsComponent),
        title: 'ARGUS | Threat Reports'
      },
      {
        path: 'sim',
        loadComponent: () => import('./features/simulation/simulation-lab.component').then(m => m.SimulationLabComponent),
        title: 'ARGUS | Telemetry Replay & Sensor Validation'
      }
    ]
  },
  {
    path: '**',
    redirectTo: ''
  }
];
