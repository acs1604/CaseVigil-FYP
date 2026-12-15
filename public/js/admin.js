
(async function () {
  const message = document.querySelector("#admin-message");
  const tbody = document.querySelector("#admin-users-body");

  const roles = ["REPORTER", "ANALYST", "RESPONDER"];

  function addCell(row, value) {
    const cell = document.createElement("td");
    cell.textContent = String(value ?? "—");
    row.appendChild(cell);
    return cell;
  }

  async function loadUsers() {
    message.textContent = "Loading registered users...";

    const response = await fetch("/api/admin/users", {
      credentials: "same-origin"
    });

    if (response.status === 401) {
      window.location.replace("/login.html");
      return;
    }

    if (response.status === 403) {
      message.textContent = "Administrator access required.";
      tbody.replaceChildren();
      return;
    }

    if (!response.ok) {
      throw new Error("Unable to retrieve registered users");
    }

    const result = await response.json();
    const users = result.users ?? [];

    tbody.replaceChildren();

    for (const user of users) {
      const row = document.createElement("tr");

      addCell(row, user.name);
      addCell(row, user.email);

      const roleCell = document.createElement("td");
      const roleSelect = document.createElement("select");

      for (const role of roles) {
        const option = document.createElement("option");
        option.value = role;
        option.textContent = role;
        roleSelect.appendChild(option);
      }

      roleSelect.value = user.role;
      roleCell.appendChild(roleSelect);
      row.appendChild(roleCell);

      addCell(
        row,
        user.is_active === 1 ? "Active" : "Inactive"
      );

      addCell(
        row,
        user.is_admin === 1 ? "Yes" : "No"
      );

      const actionCell = document.createElement("td");
      const saveButton = document.createElement("button");

      saveButton.textContent = "Save";
      saveButton.className = "secondary-button";

      // Protect the Administrator account from self-modification
      if (user.is_admin === 1) {
        roleSelect.disabled = true;
        saveButton.disabled = true;
      }

      saveButton.addEventListener("click", async () => {
        const selectedRole = roleSelect.value;

        if (selectedRole === user.role) {
          message.textContent = "No role change required.";
          return;
        }

        const confirmed = confirm(
          `Change ${user.name}'s role from ${user.role} to ${selectedRole}?`
        );

        if (!confirmed) {
          return;
        }

        saveButton.disabled = true;
        roleSelect.disabled = true;
        message.textContent = "Updating user role...";

        try {
          const response = await fetch(
            `/api/admin/users/${encodeURIComponent(user.id)}/role`,
            {
              method: "PATCH",
              credentials: "same-origin",
              headers: {
                "Content-Type": "application/json"
              },
              body: JSON.stringify({
                role: selectedRole
              })
            }
          );

          const result = await response.json();

          if (!response.ok) {
            throw new Error(
              result.error || "Unable to update role"
            );
          }

          message.textContent = "User role updated successfully.";
          await loadUsers();

        } catch (error) {
          console.error("Role update failed:", error);

          message.textContent =
            error instanceof Error
              ? error.message
              : "Unable to update user role";

          saveButton.disabled = false;
          roleSelect.disabled = false;
        }
      });

      actionCell.appendChild(saveButton);
      row.appendChild(actionCell);
      tbody.appendChild(row);
    }

    message.textContent =
      `${users.length} registered account(s) found.`;
  }

  try {
    await loadUsers();
  } catch (error) {
    console.error("Admin users loading failed:", error);
    message.textContent = "Unable to load registered users.";
  }
})();
