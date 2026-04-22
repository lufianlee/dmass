import winston from 'winston';
import path from 'path';
import fs from 'fs';

const LOG_DIR = process.env.DMASS_LOG_DIR ?? path.join(process.cwd(), 'logs');

// 로그 디렉토리 보장
try {
  fs.mkdirSync(LOG_DIR, { recursive: true });
} catch (err) {
  // 디렉토리 생성 실패 시에도 프로세스는 계속 동작 (콘솔 출력으로 fallback)
  console.warn(`[logger] 로그 디렉토리 생성 실패: ${LOG_DIR} -- ${(err as Error).message}`);
}

const base_format = winston.format.combine(
  winston.format.timestamp(),
  winston.format.errors({ stack: true }),
  winston.format.splat(),
  winston.format.json(),
);

export function create_logger(name: string): winston.Logger {
  const transports: winston.transport[] = [
    new winston.transports.Console({
      level: process.env.DMASS_LOG_LEVEL ?? 'info',
      format: winston.format.combine(
        winston.format.colorize(),
        winston.format.timestamp(),
        winston.format.printf((info) => {
          const ts = info.timestamp as string;
          const lvl = info.level;
          const msg = typeof info.message === 'object'
            ? JSON.stringify(info.message)
            : String(info.message);
          return `${ts} [${name}] ${lvl}: ${msg}`;
        }),
      ),
    }),
  ];

  // 파일 transport는 디렉토리 생성 성공 시에만 추가
  try {
    if (fs.existsSync(LOG_DIR)) {
      transports.push(
        new winston.transports.File({
          filename: path.join(LOG_DIR, `${name}.log`),
          level: 'debug',
          format: base_format,
          maxsize: 10 * 1024 * 1024,
          maxFiles: 5,
        }),
      );
    }
  } catch {
    // 파일 transport 추가 실패 시 무시 (콘솔만 사용)
  }

  return winston.createLogger({
    defaultMeta: { component: name },
    transports,
    exitOnError: false,
  });
}

export const logger = create_logger('dmass');
