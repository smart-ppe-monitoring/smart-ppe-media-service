declare global {
  namespace Express {
    interface Request {
      id?: string;
      traceId?: string;
      correlationId?: string;
      user?: {
        id: string;
        email: string;
        role: string;
        roleId?: string;
        siteId?: string | null;
        siteIds?: string[];
        mustChangePassword?: boolean;
        permissions?: string[];
      };
      apiKey?: {
        id: string;
        name: string;
        prefix: string;
        permissions?: string[];
      };
    }
  }
}

export {};
