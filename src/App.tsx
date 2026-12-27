import React from 'react';
import { LoxvltProvider, useLoxvlt } from './store/useLoxvltStore';
import { BrandLogo } from './components/common/BrandLogo';
import { BottomNav } from './components/common/BottomNav';
import { ToastBanner } from './components/common/UiPrimitives';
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

  if (stage === 'booting') {
    return (
      <div className="lox-shell flex flex-col items-center justify-center gap-4">
        <BrandLogo variant="mark" className="h-16 animate-pulse" />
        <p className="text-xs text-[var(--text-muted)] tracking-wide">Initializing secure enclave…</p>
      </div>
    );
  }

  if (stage === 'locked') {
    return (
      <>
        <ToastBanner toast={toast} />
        <Unlock />
      </>
    );
  }

  if (stage !== 'unlocked') {
    return (
      <>
        <ToastBanner toast={toast} />
        <Onboarding />
      </>
    );
  }

  return (
    <div className="lox-shell">
      <ToastBanner toast={toast} />
      <main>
        {route === 'home' && <Home />}
        {route === 'vault' && <Vault />}
        {route === 'generator' && <Generator />}
        {route === 'security' && <Security />}
        {route === 'settings' && <Settings />}
        {route === 'about' && <About />}
      </main>
      <BottomNav />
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
