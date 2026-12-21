#!/usr/bin/env python3
"""Migrate an existing, dedicated account database using AIDEFENDER_PLATFORM_DB_*.

This command is explicit and is never run by FastAPI startup. Provision the
database separately. Do not point these credentials at a sample database.
"""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.platform_database import PlatformDatabaseSettings, migrate_platform_database


def main():
    try:
        settings = PlatformDatabaseSettings.from_environment()
        with settings.connect() as connection:
            applied = migrate_platform_database(connection)
    except (ValueError, RuntimeError) as error:
        print(str(error), file=sys.stderr)
        return 1
    except Exception as error:
        # Driver exceptions may include connection details. Keep credentials out of output.
        print("Platform migration failed (" + type(error).__name__ + ")", file=sys.stderr)
        return 1
    print("Platform migrations applied: " + (", ".join(applied) or "already current"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
