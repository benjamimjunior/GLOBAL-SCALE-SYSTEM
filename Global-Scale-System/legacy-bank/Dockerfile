FROM eclipse-temurin:17-jdk-jammy

RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY src /app/src
RUN javac -encoding UTF-8 -d /app/out $(find /app/src -name '*.java')

ENV LEGACY_PORT=8443 \
    LEGACY_P12=/certs/legacy-bank.p12 \
    LEGACY_P12_PASSWORD=gss-lab \
    LEGACY_DATA=/var/lib/legacy/transfers.log

EXPOSE 8443
CMD ["java", "-cp", "/app/out", "mz.isutc.gss.legacy.LegacyBank"]
