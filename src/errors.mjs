export class SkillGateError extends Error {
  constructor(message, options = {}) {
    super(message, options);
    this.name = "SkillGateError";
    this.exitCode = options.exitCode ?? 1;
  }
}

export class UsageError extends SkillGateError {
  constructor(message) {
    super(message, { exitCode: 2 });
    this.name = "UsageError";
  }
}

export class IntegrityError extends SkillGateError {
  constructor(message) {
    super(message, { exitCode: 2 });
    this.name = "IntegrityError";
  }
}
