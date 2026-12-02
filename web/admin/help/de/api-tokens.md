# API-Token

API-Token erlauben Skripten und anderen Systemen, die Admin-API mit einer der drei Administrationsrollen zu verwenden.

- Der Tokenwert wird nur einmal angezeigt, direkt nach dem Erstellen. Legen Sie ihn in einem Geheimnisspeicher ab.
- Das Erstellen eines Tokens ist eine Rollenzuweisung und wird mit Ersteller und Rolle protokolliert.
- Jede mit einem Token vorgenommene Änderung wird protokolliert und dem Token zugeordnet.
- Löschen Sie ein Token, um es zu widerrufen.
