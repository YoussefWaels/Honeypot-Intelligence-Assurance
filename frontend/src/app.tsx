import { Component, type ReactNode } from 'react';
import { Link, Route, Routes, useLocation } from 'react-router';
import { Layout } from '@/components/layout';
import { PageHeader } from '@/components/page';
import { LoadingState } from '@/components/states';
import { ZoneProvider } from '@/components/time';
import { Button } from '@/components/ui/button';
import { AlertPage } from '@/pages/alert';
import { AlertsPage } from '@/pages/alerts';
import { ComparisonPage, HistoryPage, ReportPage } from '@/pages/assessments';
import { ActivityReportPage } from '@/pages/activity-report';
import { AssurancePage } from '@/pages/assurance';
import { DetectionRulePage, DetectionRulesPage } from '@/pages/detection-rules';
import { EventsPage } from '@/pages/events';
import { HoneypotPage, HoneypotsPage } from '@/pages/honeypots';
import { OverviewPage } from '@/pages/overview';
import { SettingsPage } from '@/pages/settings';
import { SourcePage } from '@/pages/source';
import { SignInPage } from '@/pages/sign-in';
import { SessionProvider, useSession } from '@/session/session';

function Notice({ title, children }: { title: string; children: ReactNode }): ReactNode {
  return (
    <main className="flex min-h-dvh flex-col items-center justify-center gap-4 p-6 text-center">
      <h1 className="font-display text-[26px] font-[650]">{title}</h1>
      {children}
    </main>
  );
}
class ErrorBoundary extends Component<{ children: ReactNode }, { failed: boolean }> {
  override state = { failed: false };
  static getDerivedStateFromError(): { failed: boolean } {
    return { failed: true };
  }
  override render(): ReactNode {
    return this.state.failed ? (
      <Notice title="This page could not be shown">
        <Button
          onClick={() => {
            window.location.reload();
          }}
        >
          Reload
        </Button>
      </Notice>
    ) : (
      this.props.children
    );
  }
}
function NotFound(): ReactNode {
  return (
    <>
      <PageHeader title="Page not found" subtitle="Check the address, or choose a page from the menu." />
      <Link to="/" className="link justify-self-start">
        Go to the overview
      </Link>
    </>
  );
}

/** Without a session there is only the sign-in page, whatever the address. */
function Pages(): ReactNode {
  const { state, check } = useSession(),
    { pathname } = useLocation();
  if (state.status === 'loading')
    return (
      <main className="mx-auto max-w-sm p-8">
        <LoadingState />
      </main>
    );
  if (state.status === 'unavailable')
    return (
      <Notice title="The server did not answer">
        <p className="text-text-muted">Check that the web API is running, then try again.</p>
        <Button
          onClick={() => {
            void check();
          }}
        >
          Try again
        </Button>
      </Notice>
    );
  if (state.status === 'signed-out') return <SignInPage ended={state.ended} />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<OverviewPage />} />
        <Route path="honeypots" element={<HoneypotsPage />} />
        <Route path="honeypots/:instanceId" element={<HoneypotPage key={pathname} />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="sources" element={<SourcePage />} />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/settings" element={<DetectionRulesPage />} />
        <Route path="alerts/settings/:key" element={<DetectionRulePage key={pathname} />} />
        <Route path="alerts/:alertId" element={<AlertPage key={pathname} />} />
        <Route path="assurance" element={<AssurancePage />} />
        <Route path="assurance/history" element={<HistoryPage />} />
        <Route path="assurance/history/:instanceId" element={<HistoryPage key={pathname} />} />
        <Route path="assurance/reports/:assessmentId" element={<ReportPage key={pathname} />} />
        <Route path="assurance/compare" element={<ComparisonPage />} />
        <Route path="report" element={<ActivityReportPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
export function App(): ReactNode {
  return (
    <ErrorBoundary>
      <SessionProvider>
        <ZoneProvider>
          <Pages />
        </ZoneProvider>
      </SessionProvider>
    </ErrorBoundary>
  );
}
