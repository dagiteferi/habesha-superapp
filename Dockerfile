FROM maven:3.9-eclipse-temurin-25 AS build
WORKDIR /src
COPY pom.xml .
COPY src src
RUN mvn -B -q package -DskipTests

FROM eclipse-temurin:25-jre
COPY --from=build /src/target/app.jar /app.jar
USER 10001
EXPOSE 8080
ENTRYPOINT ["java","-jar","/app.jar"]
