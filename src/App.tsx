import React, { useEffect, useState } from 'react';
import { LoxvltProvider, useLoxvlt } from './store/useLoxvltStore';
import { readShareTokenFromHash } from './security';
import { BrandLogo } from './components/common/BrandLogo';
import { BottomNav } from './components/common/BottomNav';
import { DesktopSidebar } from './components/common/DesktopSidebar';
import { ToastBanner } from './components/common/UiPrimitives';
import { ImportShareModal } from './components/settings/ImportShareModal';
import { Onboarding } from './pages/Onboarding';
import { Unlock } from './pages/Unlock';
import { Home } from './pages/Home';
import { Vault } from './pages/Vault';
import { Generator } from './pages/Generator';
import { Security } from './pages/Security';
import { Settings } from './pages/Settings';
import { About } from './pages/About';

const AppRouter: React.FC = () => {
  const { stage, route, toast } = useLoxvlt();
  const [shareToken, setShareToken] = useState<string | null>(() => readShareTokenFromHash());

  useEffect(() => {
    const onHash = () => {
      const tok = readShareTokenFromHash();
      if (tok) setShareToken(tok);
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const shareOverlay = shareToken ? (
    <ImportShareModal token={shareToken} onDismiss={() => setShareToken(null)} />
  ) : null;

  if (stage === 'booting') {
    return (
      <div className="lox-shell lox-fade-in flex flex-col items-center justify-center gap-4">
        <BrandLogo variant="mark" className="h-16 lox-float" />
        <p className="text-xs text-[var(--text-muted)] tracking-wide">Initializing secure enclave…</p>
        {shareOverlay}
      </div>
    );
  }

  if (stage === 'locked') {
    return (
      <>
        <ToastBanner toast={toast} />
        <div key="locked" className="lox-page-enter">
          <Unlock />
        </div>
        {shareOverlay}
      </>
    );
  }

  if (stage !== 'unlocked') {
    return (
      <>
        <ToastBanner toast={toast} />
        <div key={stage} className="lox-page-enter">
          <Onboarding />
        </div>
        {shareOverlay}
      </>
    );
  }

  return (
    <div className="min-h-dvh w-full flex justify-center lg:justify-start">
      <ToastBanner toast={toast} />
      <DesktopSidebar />
      <main className="w-full max-w-[480px] lg:max-w-5xl lg:flex-1 lg:mx-auto min-h-dvh relative">
        <div key={route} className="lox-page-enter">
          {route === 'home' && <Home />}
          {route === 'vault' && <Vault />}
          {route === 'generator' && <Generator />}
          {route === 'security' && <Security />}
          {route === 'settings' && <Settings />}
          {route === 'about' && <About />}
        </div>
      </main>
      <BottomNav />
      {shareOverlay}
    </div>
  );
};

export function App() {
  return (
    <LoxvltProvider>
      <AppRouter />
    </LoxvltProvider>
  );
}

export default App;
