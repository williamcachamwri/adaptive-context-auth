import { create } from "zustand";

type User = {
  id: string;
  email: string;
  displayName: string;
};

type Session = {
  id: string;
  userId: string;
  deviceId: string;
  expiresAt: string;
};

type AuthState = {
  user: User | null;
  session: Session | null;
  setAuth: (user: User | null, session: Session | null) => void;
  clear: () => void;
};

export const useAuthStore = create<AuthState>((set) => ({
  user: null,
  session: null,
  setAuth: (user, session) => set({ user, session }),
  clear: () => set({ user: null, session: null })
}));
