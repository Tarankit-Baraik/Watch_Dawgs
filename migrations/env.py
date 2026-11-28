from logging.config import fileConfig

from alembic import context

from watch_dawgs.config import load_dotenv
from watch_dawgs.db import Base, make_engine

config = context.config
if config.config_file_name:
    fileConfig(config.config_file_name)

url = config.get_main_option("sqlalchemy.url")
if not url:
    load_dotenv()  # tests set sqlalchemy.url and never read .env
engine = make_engine(url)
with engine.connect() as connection:
    context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()
