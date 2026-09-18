FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssh-client sshpass rsyslog sudo && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --shell /bin/bash labuser && echo 'labuser:lab-password' | chpasswd && mkdir -p /run/sshd
COPY exercise.sh /usr/local/bin/exercise-lab
COPY start.sh /usr/local/bin/start-lab
CMD ["sh", "/usr/local/bin/start-lab"]
