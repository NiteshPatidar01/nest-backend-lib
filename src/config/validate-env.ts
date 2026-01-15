import { IsInt, IsOptional, IsString, Min, validateSync } from 'class-validator';

class EnvVars {
  @IsString()
  DATABASE_URL!: string;

  @IsString()
  JWT_ACCESS_SECRET!: string;

  @IsString()
  JWT_REFRESH_SECRET!: string;

  @IsString()
  JWT_ACCESS_EXPIRES_IN!: string;

  @IsString()
  JWT_REFRESH_EXPIRES_IN!: string;

  @IsOptional()
  @IsInt()
  @Min(1)
  PORT?: number;

  @IsOptional()
  @IsInt()
  @Min(4)
  BCRYPT_SALT_ROUNDS?: number;
}

/**
 * Used by ConfigModule.forRoot({ validate })
 * Fails fast if required env vars are missing / invalid.
 */
export function validateEnv(config: Record<string, unknown>) {
  const env = new EnvVars();

  // required strings
  env.DATABASE_URL = String(config.DATABASE_URL ?? '');
  env.JWT_ACCESS_SECRET = String(config.JWT_ACCESS_SECRET ?? '');
  env.JWT_REFRESH_SECRET = String(config.JWT_REFRESH_SECRET ?? '');
  env.JWT_ACCESS_EXPIRES_IN = String(config.JWT_ACCESS_EXPIRES_IN ?? '');
  env.JWT_REFRESH_EXPIRES_IN = String(config.JWT_REFRESH_EXPIRES_IN ?? '');

  // optional ints
  if (config.PORT !== undefined) env.PORT = Number(config.PORT);
  if (config.BCRYPT_SALT_ROUNDS !== undefined)
    env.BCRYPT_SALT_ROUNDS = Number(config.BCRYPT_SALT_ROUNDS);

  const errors = validateSync(env, { skipMissingProperties: false });
  if (errors.length) {
    const messages = errors
      .map((e) => Object.values(e.constraints ?? {}).join(', '))
      .filter(Boolean)
      .join('; ');
    throw new Error(`Environment validation failed: ${messages}`);
  }

  return config;
}
