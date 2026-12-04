import { create } from "zustand";

type Theme = "light" | "dark";
interface Preferences {
  theme: Theme;
  toggleTheme: () => void;
}

export const usePreferences = create<Preferences>((set) => ({
  theme: document.documentElement.dataset.theme === "dark" ? "dark" : "light",
  toggleTheme: () =>
    set((state) => {
      const theme = state.theme === "light" ? "dark" : "light";
      document.documentElement.dataset.theme = theme;
      return { theme };
    }),
}));
