import { createParamDecorator, ExecutionContext } from '@nestjs/common';

export type AuthUser = { id: number; email: string; name: string };

export const CurrentUser = createParamDecorator(
  (_data: unknown, ctx: ExecutionContext): AuthUser | undefined => {
    const req = ctx.switchToHttp().getRequest();
    return req.user as AuthUser | undefined;
  },
);
