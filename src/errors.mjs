export class SkillQuarantineError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = "SkillQuarantineError";
    this.exitCode = options.exitCode ?? 1;
  }
}

export class UsageError extends SkillQuarantineError {
  constructor(message) {
    super(message, { exitCode: 2 });
    this.name = "UsageError";
  }
}

export class IntegrityError extends SkillQuarantineError {
  constructor(message) {
    super(message, { exitCode: 2 });
    this.name = "IntegrityError";
  }
}
