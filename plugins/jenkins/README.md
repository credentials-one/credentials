# `credentials-one` Jenkins Plugin

Official zero-knowledge Jenkins plugin (`credentials-one.hpi`) for [Credentials.one](https://credentials.one) (`/api/v1`) with pipeline `withCredentials` log masking.

## Jenkinsfile Usage

```groovy
pipeline {
  agent any
  stages {
    stage('Deploy') {
      steps {
        withCredentials([credentialsOne(
          item: 'Production DB',
          usernameVariable: 'DB_USER',
          passwordVariable: 'DB_PASS'
        )]) {
          sh 'echo "Using user $DB_USER (password masked automatically)"'
        }
      }
    }
  }
}
```

## Build `.hpi` for Jenkins Update Center

```bash
cd ../../sdks/java && mvn install
cd ../../plugins/jenkins && mvn package
# Output: target/credentials-one.hpi
```
