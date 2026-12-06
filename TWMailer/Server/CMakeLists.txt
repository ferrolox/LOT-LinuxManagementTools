add_executable(TWMailerServer main.c
        authenticate.h
        authenticate.c)

target_compile_options(TWMailerServer PRIVATE -Wall -Wextra -Wpedantic)