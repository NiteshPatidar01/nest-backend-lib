import { Injectable, UnauthorizedException } from '@nestjs/common';
import { UsersService } from '../users/users.service';
import { JwtService } from '@nestjs/jwt';
import * as bcrypt from 'bcrypt';
import { ConfigService } from '@nestjs/config';

@Injectable()
export class AuthService {
  constructor(
    private readonly usersService: UsersService,
    private readonly jwt: JwtService,
    private readonly config: ConfigService,
  ) {}

  private saltRounds() {
    return this.config.get<number>('BCRYPT_SALT_ROUNDS') ?? 10;
  }

  private accessSecret() {
    return this.config.getOrThrow<string>('JWT_ACCESS_SECRET');
  }
  private refreshSecret() {
    return this.config.getOrThrow<string>('JWT_REFRESH_SECRET');
  }

  private accessExpiresIn() {
    return this.config.get<string>('JWT_ACCESS_EXPIRES_IN') ?? '15m';
  }
  private refreshExpiresIn() {
    return this.config.get<string>('JWT_REFRESH_EXPIRES_IN') ?? '7d';
  }

  private async signTokens(user: { id: number; email: string; name: string }) {
    const payload = { sub: user.id, email: user.email, name: user.name };

    const accessToken = await this.jwt.signAsync(payload, {
      secret: this.accessSecret(),
      expiresIn: this.accessExpiresIn() as any,
    });

    const refreshToken = await this.jwt.signAsync(payload, {
      secret: this.refreshSecret(),
      expiresIn: this.refreshExpiresIn() as any,
    });

    return { accessToken, refreshToken };
  }

  async register(dto: { email: string; name: string; password: string }) {
    const passwordHash = await bcrypt.hash(dto.password, this.saltRounds());

    const created = await this.usersService.createUser({
      email: dto.email,
      name: dto.name,
      passwordHash,
    });

    const user = await this.usersService.findByEmail(dto.email);
    if (!user) throw new UnauthorizedException();

    const tokens = await this.signTokens({
      id: user.id,
      email: user.email,
      name: user.name,
    });

    const refreshTokenHash = await bcrypt.hash(tokens.refreshToken, this.saltRounds());
    await this.usersService.updateRefreshTokenHash(user.id, refreshTokenHash);

    return tokens;
  }

  async login(dto: { email: string; password: string }) {
    const user = await this.usersService.findByEmail(dto.email);
    if (!user) throw new UnauthorizedException('Invalid email or password');

    const ok = await bcrypt.compare(dto.password, user.passwordHash);
    if (!ok) throw new UnauthorizedException('Invalid email or password');

    const tokens = await this.signTokens({
      id: user.id,
      email: user.email,
      name: user.name,
    });

    const refreshTokenHash = await bcrypt.hash(tokens.refreshToken, this.saltRounds());
    await this.usersService.updateRefreshTokenHash(user.id, refreshTokenHash);

    return tokens;
  }

  async refresh(refreshToken: string) {
    let payload: any;
    try {
      payload = await this.jwt.verifyAsync(refreshToken, {
        secret: this.refreshSecret(),
      });
    } catch {
      throw new UnauthorizedException('Invalid refresh token');
    }

    // 2) find user
    const userId = payload.sub as number;
    const user = await this.usersService.findById(userId);
    if (!user || !user.refreshTokenHash) {
      throw new UnauthorizedException('Refresh token not recognized');
    }

    // 3) compare incoming refresh token with stored hash
    const ok = await bcrypt.compare(refreshToken, user.refreshTokenHash);
    if (!ok) throw new UnauthorizedException('Refresh token not recognized');

    // 4) rotate tokens: issue new pair + store new refresh hash
    const tokens = await this.signTokens({
      id: user.id,
      email: user.email,
      name: user.name,
    });

    const newHash = await bcrypt.hash(tokens.refreshToken, this.saltRounds());
    await this.usersService.updateRefreshTokenHash(user.id, newHash);

    return tokens;
  }

  // used by access-token strategy validate()
  validateJwtPayload(payload: { sub: number; email: string; name: string }) {
    return { id: payload.sub, email: payload.email, name: payload.name };
  }
}
