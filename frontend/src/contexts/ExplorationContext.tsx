import { useState, useCallback, type ReactNode } from 'react';
import { ExplorationContext } from './useExploration';

export function ExplorationProvider({ children }: { children: ReactNode }) {
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [darkMode, setDarkMode] = useState(
    () => window.matchMedia('(prefers-color-scheme: dark)').matches
  );
  const [presentationMode, setPresentationMode] = useState(false);

  const toggleSidebar = useCallback(() => setSidebarOpen(prev => !prev), []);
  const toggleDarkMode = useCallback(() => {
    setDarkMode(prev => {
      const next = !prev;
      document.documentElement.classList.toggle('dark', next);
      return next;
    });
  }, []);
  const togglePresentationMode = useCallback(() => setPresentationMode(prev => !prev), []);

  return (
    <ExplorationContext.Provider
      value={{
        sidebarOpen,
        darkMode,
        presentationMode,
        toggleSidebar,
        setSidebarOpen,
        toggleDarkMode,
        togglePresentationMode,
      }}
    >
      {children}
    </ExplorationContext.Provider>
  );
}
