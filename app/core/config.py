from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    db_server: str
    db_name: str
    db_user: str
    db_password: str
    db_driver: str

    secret_key: str
    algorithm: str
    access_token_expire_minutes: int

    smtp_host: str
    smtp_port: int
    smtp_user: str
    smtp_password: str

    class Config:
        env_file = ".env"

settings = Settings()