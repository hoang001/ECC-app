from dataclasses import dataclass, field


@dataclass
class TraceLogger:
    enabled: bool = True
    max_entries: int = 300
    entries: list[str] = field(default_factory=list)

    def add(self, message: str) -> None:
        if not self.enabled:
            return
        if len(self.entries) < self.max_entries:
            self.entries.append(message)
        elif len(self.entries) == self.max_entries:
            self.entries.append("... nhật ký tính toán đã được rút gọn ...")

    def extend(self, messages: list[str]) -> None:
        for message in messages:
            self.add(message)

    def clear(self) -> None:
        self.entries.clear()

    def text(self) -> str:
        return "\n".join(self.entries)
