import { createContext, useContext } from 'react';

interface ExplorationState {
  sidebarOpen: boolean;
  darkMode: boolean;
  presentationMode: boolean;
}

interface ExplorationContextValue extends ExplorationState {
  toggleSidebar: () => void;
  setSidebarOpen: (open: boolean) => void;
  toggleDarkMode: () => void;
  togglePresentationMode: () => void;
}

export const ExplorationContext = createContext<ExplorationContextValue | null>(null);

export function useExploration(): ExplorationContextValue {
  const ctx = useContext(ExplorationContext);
  if (!ctx) {
    throw new Error('useExploration must be used within ExplorationProvider');
  }
  return ctx;
}
