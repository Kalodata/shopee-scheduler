class RegistrationError(RuntimeError):
    def __init__(self, step, detail, official=None):
        self.step = step
        self.detail = detail
        self.official = official
        super().__init__(f"[{step}] {detail}")
