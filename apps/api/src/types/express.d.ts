import type { Session, User } from "@prisma/client";

declare global {
  namespace Express {
    interface Request {
      authSession?: Session;
      authUser?: User;
    }
  }
}

export {};
